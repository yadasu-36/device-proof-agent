use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use device_proof_agent::diagnostics as log;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::native::{Host, MAX_FRAME, Request};
use crate::platform::PlatformStore;
use crate::{RequestWindow, deployment};

#[cfg(windows)]
#[path = "broker_windows.rs"]
mod local;
#[cfg(target_os = "macos")]
#[path = "broker_macos.rs"]
mod local;

#[path = "window.rs"]
mod window;

const TIME_LIMIT: Duration = Duration::from_secs(14);
const MAX_RESPONSE: usize = 128 * 1024;

struct Server {
    host: Host<PlatformStore>,
    profile_hash: [u8; 32],
    window: Mutex<RequestWindow>,
    signing: Mutex<()>,
}

impl Server {
    fn reply(&self, request: Request) -> Value {
        let id = request.id;
        let Ok(_guard) = self.signing.try_lock() else {
            log::fail("request", "signer_busy");
            return json!({"id":id, "error":"busy"});
        };
        if !self.window.lock().is_ok_and(|mut window| window.accept()) {
            log::fail("request", "rate_limited");
            return json!({"id":id, "error":"busy"});
        }
        match self.host.handle(request) {
            Ok(data) => json!({"id":id, "data":data}),
            Err(code) => json!({"id":id, "error":code}),
        }
    }
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin), limit: usize) -> io::Result<Vec<u8>> {
    let size = stream.read_u32_le().await? as usize;
    if !(1..=limit).contains(&size) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut frame = vec![0; size];
    stream.read_exact(&mut frame).await?;
    Ok(frame)
}

async fn process(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    server: Arc<Server>,
) -> io::Result<()> {
    let mut fingerprint = [0; 32];
    stream.read_exact(&mut fingerprint).await?;
    if fingerprint != server.profile_hash {
        log::fail("ipc", "configuration_mismatch");
        return Err(io::ErrorKind::InvalidData.into());
    }
    let request: Request = serde_json::from_slice(&read_frame(&mut stream, MAX_FRAME).await?)?;
    // In window deployments the IPC channel is only for the installer self-check.
    if server.host.window.is_some()
        && !matches!(request.operation.as_str(), "health" | "capabilities")
    {
        log::fail("ipc", "operation_denied");
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // This status belongs to the current daemon. Do not expose it on the
    // browser bridge or add a signing operation to the local protocol.
    #[cfg(target_os = "macos")]
    let install_status = server.host.window.is_some() && request.operation == "health";
    let data = tokio::task::spawn_blocking(move || server.reply(request)).await?;
    #[cfg(target_os = "macos")]
    let data = if install_status && data["data"]["status"] == "running" {
        let mut reply = data;
        reply["data"]["servicePid"] = json!(std::process::id());
        reply["data"]["installKeyVerified"] = json!(crate::platform::install_key_verified());
        reply
    } else {
        data
    };
    let output = serde_json::to_vec(&data)?;
    stream.write_u32_le(output.len() as u32).await?;
    stream.write_all(&output).await?;
    stream.flush().await?;
    stream.read_u8().await?;
    Ok(())
}

fn configured_server(profile: &str, host: Host<PlatformStore>) -> Arc<Server> {
    Arc::new(Server {
        host,
        profile_hash: Sha256::digest(profile).into(),
        window: Mutex::new(RequestWindow {
            started_at: Instant::now(),
            request_count: 0,
        }),
        signing: Mutex::new(()),
    })
}

// The standalone development binary uses the logged-in user's keys and has
// no system socket. Installed builds dispatch only through the service entry.
#[tokio::main]
pub(crate) async fn development_window(profile: &str) -> Result<(), ()> {
    let server = configured_server(profile, Host::new(profile, PlatformStore)?);
    if server.host.window.is_none() || deployment::SERVICE_MODE.is_some() {
        return Err(());
    }
    let socket = tokio::net::TcpListener::bind(window::ADDRESS)
        .await
        .map_err(|_| ())?;
    axum::serve(socket, window::router(server))
        .await
        .map_err(|_| ())
}

pub fn serve_installed() -> Result<(), ()> {
    log::ok("service", "starting");
    let profile = deployment::installed().inspect_err(|_| log::fail("config", "read_failed"))?;
    match profile {
        Some(profile) => {
            let result = serve(&profile);
            if result.is_ok() {
                log::ok("service", "stopped");
            } else {
                log::fail("service", "stopped");
            }
            result
        }
        None => {
            log::fail("config", "missing");
            Err(())
        }
    }
}

#[tokio::main]
async fn serve(profile: &str) -> Result<(), ()> {
    let host = deployment::host(profile).inspect_err(|_| log::fail("config", "invalid_profile"))?;
    let server = configured_server(profile, host);
    log::ok("config", "loaded");
    #[cfg(target_os = "macos")]
    crate::platform::prepare_service().map_err(|_| log::fail("service", "device_key_failed"))?;
    let mut listener =
        local::Listener::open().map_err(|error| log::io_error("ipc.bind", &error))?;
    let http = if server.host.window.is_some() {
        let listener = tokio::net::TcpListener::bind(window::ADDRESS)
            .await
            .map_err(|error| log::io_error("window.bind", &error))?;
        Some((listener, window::router(server.clone())))
    } else {
        None
    };
    let browser = async move {
        match http {
            Some((socket, app)) => axum::serve(socket, app).await,
            None => std::future::pending().await,
        }
    };
    tokio::pin!(browser);
    let capacity = Arc::new(Semaphore::new(16));
    #[cfg(windows)]
    crate::service::running().map_err(|err| log::io_error("service.report_running", &err))?;
    log::maintain_while_serving();
    log::ok(
        "service",
        if server.host.window.is_some() {
            "window_running"
        } else {
            "extension_running"
        },
    );
    let stop = crate::shutdown_signal();
    tokio::pin!(stop);
    loop {
        tokio::select! {
            _ = &mut stop => return Ok(()),
            _ = &mut browser => {
                log::fail("window", "listener_stopped");
                return Err(());
            }
            connection = listener.accept() => {
                let stream = connection.map_err(|err| log::io_error("ipc.accept", &err))?;
                let Ok(permit) = capacity.clone().try_acquire_owned() else {
                    log::fail("ipc", "busy");
                    continue;
                };
                let service = server.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match timeout(TIME_LIMIT, process(stream, service)).await {
                        Err(_) => log::fail("ipc", "timeout"),
                        Ok(Err(error)) => log::io_error("ipc.request", &error),
                        Ok(Ok(())) => {}
                    }
                });
            }
        }
    }
}

async fn exchange(profile: &str, frame: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = local::connect().await?;
    stream.write_all(&Sha256::digest(profile)).await?;
    stream.write_u32_le(frame.len() as u32).await?;
    stream.write_all(frame).await?;
    stream.flush().await?;
    let reply = read_frame(&mut stream, MAX_RESPONSE).await?;
    stream.write_u8(1).await?;
    Ok(reply)
}

fn forward(profile: &str, frame: &[u8]) -> Result<Vec<u8>, ()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    runtime
        .block_on(async { timeout(TIME_LIMIT, exchange(profile, frame)).await })
        .map_err(|_| log::fail("ipc.forward", "timeout"))?
        .map_err(|error| log::io_error("ipc.forward", &error))
}

fn check(profile: &str, host: &Host<PlatformStore>) -> Result<(), ()> {
    // A dynamic-only window profile has no pre-registered site. This IPC check
    // never requests a proof and does not authorize any browser window.
    let origin = match host.origins.first() {
        Some(origin) => origin.as_str(),
        None if host.window.is_some() => "http://localhost",
        None => return Err(()),
    };
    #[cfg(target_os = "macos")]
    let mut installation = None;
    for operation in ["health", "capabilities"] {
        let frame = serde_json::to_vec(&json!({
            "id":1, "origin":origin, "operation":operation,
            "deviceContext":URL_SAFE_NO_PAD.encode([0u8; 32])
        }))
        .map_err(|_| ())?;
        let reply: Value = serde_json::from_slice(&forward(profile, &frame)?).map_err(|_| ())?;
        let data = &reply["data"];
        if operation == "health" {
            if data["status"] != "running" || data["version"] != env!("CARGO_PKG_VERSION") {
                log::fail("self_check", "status_or_version_mismatch");
                return Err(());
            }
            #[cfg(target_os = "macos")]
            if host.window.is_some() {
                let pid = data["servicePid"]
                    .as_u64()
                    .filter(|pid| *pid > 0)
                    .ok_or(())?;
                let verified = data["installKeyVerified"].as_bool().ok_or(())?;
                installation = Some((pid, verified));
            }
        } else if data["protocolVersion"] != 2
            || data["firstBindRequiresConfirmation"] != false
            || data["proofEncryption"] != "HPKE-P256-HKDF-SHA256-AES256GCM"
            || data["deviceKeyStore"] == "unavailable"
        {
            log::fail(
                "self_check",
                if data["deviceKeyStore"] == "unavailable" {
                    "key_store_unavailable"
                } else {
                    "capability_mismatch"
                },
            );
            return Err(());
        }
    }
    #[cfg(target_os = "macos")]
    if let Some((pid, verified)) = installation {
        let result = if verified { "verified" } else { "not_checked" };
        println!(
            "version={} service_pid={pid} installation_key={result}",
            env!("CARGO_PKG_VERSION")
        );
    }
    Ok(())
}

fn write_registration(host: &Host<PlatformStore>) -> Result<(), ()> {
    let executable = std::env::current_exe().map_err(|_| ())?;
    let directory = executable.parent().ok_or(())?;
    let output = directory.join("org.deviceproof.agent.json");
    let data = json!({
        "name":"org.deviceproof.agent",
        "description":"Device Proof Agent",
        "path":executable,
        "type":"stdio",
        "allowed_origins":host.extensions,
    });
    let mut file = tempfile::NamedTempFile::new_in(directory).map_err(|_| ())?;
    serde_json::to_writer(&mut file, &data).map_err(|_| ())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))
            .map_err(|_| ())?;
    }
    file.persist(output).map_err(|_| ())?;
    Ok(())
}

pub fn entry() -> Result<(), ()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next().ok_or(())?;
    let caller = command.to_str().ok_or(())?;
    match caller {
        "--config" => {
            return deployment::check_configuration()
                .inspect(|_| log::ok("config.check", "validated"))
                .inspect_err(|_| log::fail("config.check", "invalid_configuration"));
        }
        "--prepare-window-config" if args.len() == 0 => {
            return deployment::prepare_window_config()
                .inspect(|_| log::ok("config.prepare", "staged"))
                .inspect_err(|_| log::fail("config.prepare", "failed"));
        }
        "--install-config" => {
            let source = args.next().ok_or(())?;
            let digest = args.next().ok_or(())?;
            if args.next().is_some() {
                return Err(());
            }
            return deployment::install_config(source.as_ref(), digest.to_str().ok_or(())?)
                .inspect(|_| log::ok("config.import", "installed"))
                .inspect_err(|_| log::fail("config.import", "failed"));
        }
        #[cfg(target_os = "macos")]
        "--remove-legacy-tls" => return crate::transport::remove().map_err(|_| ()),
        #[cfg(windows)]
        "--service" => {
            return crate::service::dispatch()
                .map_err(|err| log::io_error("service.dispatch", &err));
        }
        #[cfg(target_os = "macos")]
        "--system-agent" if args.len() == 0 => return serve_installed(),
        _ => {}
    }
    let profile = deployment::installed()
        .inspect_err(|_| log::fail("config", "read_failed"))?
        .ok_or_else(|| log::fail("config", "missing"))?;
    let host =
        deployment::host(&profile).inspect_err(|_| log::fail("config", "invalid_profile"))?;
    match caller {
        "--check-native" if args.len() == 0 => {
            log::ok("config.check", "validated");
            return Ok(());
        }
        "--write-registration" if host.window.is_none() => return write_registration(&host),
        "--check-running" => {
            return check(&profile, &host)
                .inspect(|_| log::ok("self_check", "passed"))
                .inspect_err(|_| log::fail("self_check", "failed"));
        }
        _ if host.extensions.contains(caller) => {}
        _ => return Err(()),
    }
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    loop {
        let mut header = [0; 4];
        if input.read(&mut header[..1]).map_err(|_| ())? == 0 {
            return Ok(());
        }
        input.read_exact(&mut header[1..]).map_err(|_| ())?;
        let size = u32::from_le_bytes(header) as usize;
        if !(1..=MAX_FRAME).contains(&size) {
            return Err(());
        }
        let mut frame = vec![0; size];
        input.read_exact(&mut frame).map_err(|_| ())?;
        let reply = forward(&profile, &frame)?;
        output
            .write_all(&(reply.len() as u32).to_le_bytes())
            .map_err(|_| ())?;
        output.write_all(&reply).map_err(|_| ())?;
        output.flush().map_err(|_| ())?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::rand_core::OsRng;
    use p256::pkcs8::EncodePublicKey;

    fn server(window: bool) -> Arc<Server> {
        let public_key = || {
            let signing = SigningKey::random(&mut OsRng);
            URL_SAFE_NO_PAD.encode(
                signing
                    .verifying_key()
                    .to_public_key_der()
                    .unwrap()
                    .as_bytes(),
            )
        };
        let mut profile = json!({
            "environment":"test", "challengePublicKey":public_key(), "proofEncryptionPublicKey":public_key()
        });
        if window {
            profile["allowedOrigins"] = json!(["https://ncc.example.test"]);
            profile["window"] = json!({"loginPaths":["/login.html"]});
        } else {
            profile["allowedOrigins"] = json!(["http://10.0.0.1:8012"]);
            profile["extensionIds"] = json!(["abcdefghijklmnopabcdefghijklmnop"]);
        }
        let profile = profile.to_string();
        configured_server(&profile, Host::new(&profile, PlatformStore).unwrap())
    }

    #[tokio::test]
    async fn window_requires_user_navigation_and_private_same_origin_requests() {
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;
        let router = window::router(server(true));
        for (destination, expected) in [
            ("iframe", StatusCode::FORBIDDEN),
            ("document", StatusCode::OK),
        ] {
            let req = Request::get("/verify")
                .header("host", window::ADDRESS)
                .header("sec-fetch-dest", destination)
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-user", "?1")
                .body(Body::empty())
                .unwrap();
            let response = router.clone().oneshot(req).await.unwrap();
            assert_eq!(response.status(), expected);
            if expected == StatusCode::OK {
                assert_eq!(response.headers()["cache-control"], "no-store");
                assert_eq!(response.headers()["x-frame-options"], "DENY");
            }
        }
        let mut contexts = std::collections::HashSet::new();
        for (origin, path, expected) in [
            (
                "https://ncc.example.test",
                "/login.html",
                StatusCode::FORBIDDEN,
            ),
            (
                "http://127.0.0.1:47322",
                "/other.html",
                StatusCode::FORBIDDEN,
            ),
            ("http://127.0.0.1:47322", "/login.html", StatusCode::OK),
            ("http://127.0.0.1:47322", "/login.html", StatusCode::OK),
        ] {
            let body = json!({"origin":"https://ncc.example.test", "path":path});
            let req = Request::post("/v2/start")
                .header("host", window::ADDRESS)
                .header("origin", origin)
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = router.clone().oneshot(req).await.unwrap();
            assert_eq!(response.status(), expected);
            assert!(
                !response
                    .headers()
                    .contains_key("access-control-allow-origin")
            );
            if expected == StatusCode::OK {
                let bytes = to_bytes(response.into_body(), MAX_FRAME).await.unwrap();
                let data: Value = serde_json::from_slice(&bytes).unwrap();
                let digest = data["health"]["deviceContext"].as_str().unwrap();
                assert_eq!(digest.len(), 43);
                assert_ne!(data["handle"], digest);
                assert!(contexts.insert(digest.to_owned()));
            }
        }
    }

    #[tokio::test]
    async fn only_the_form_free_signed_site_bridge_can_be_framed() {
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;
        let app = window::router(server(true));
        for (path, destination, expected) in [
            ("/bridge", "document", StatusCode::FORBIDDEN),
            ("/bridge", "iframe", StatusCode::OK),
            ("/verify", "iframe", StatusCode::FORBIDDEN),
            ("/verify", "document", StatusCode::OK),
        ] {
            let req = Request::get(path)
                .header("host", window::ADDRESS)
                .header("sec-fetch-mode", "navigate")
                .header("sec-fetch-dest", destination)
                .header("sec-fetch-user", "?1")
                .body(Body::empty())
                .unwrap();
            let response = app.clone().oneshot(req).await.unwrap();
            assert_eq!(response.status(), expected);
            if expected == StatusCode::OK {
                assert_eq!(
                    response.headers().contains_key("x-frame-options"),
                    path == "/verify"
                );
                let bytes = to_bytes(response.into_body(), MAX_FRAME).await.unwrap();
                let html = std::str::from_utf8(&bytes).unwrap();
                assert!(!html.contains("<form") && !html.contains("<input"));
                assert!(html.contains("/verify.js"));
            }
        }
    }

    #[tokio::test]
    async fn window_withholds_credentials_until_the_paired_site_answers_once() {
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, StatusCode};
        use p256::ecdsa::{Signature, signature::Signer};
        use tower::ServiceExt;

        let signer = SigningKey::random(&mut OsRng);
        let recipient = SigningKey::random(&mut OsRng);
        let export = |key: &SigningKey| {
            URL_SAFE_NO_PAD.encode(key.verifying_key().to_public_key_der().unwrap().as_bytes())
        };
        // Only public key parsing is exercised in this test.
        let login_key = rsa::RsaPublicKey::new(
            (rsa::BigUint::from(1u8) << 2048) - rsa::BigUint::from(1u8),
            rsa::BigUint::from(65537u32),
        )
        .unwrap();
        let profile = json!({
            "environment":"test", "allowedOrigins":[],
            "challengePublicKey":export(&signer), "proofEncryptionPublicKey":export(&recipient),
            "window":{
                "loginPaths":["/login.html"], "signedIntranet":true,
                "loginPublicKey":URL_SAFE_NO_PAD.encode(login_key.to_public_key_der().unwrap().as_bytes())
            }
        });
        let text = profile.to_string();
        let server = configured_server(&text, Host::new(&text, PlatformStore).unwrap());
        let app = window::router(server);
        let post = |path: &str, body: Value| {
            let request = Request::post(path)
                .header("host", window::ADDRESS)
                .header("origin", "http://127.0.0.1:47322")
                .header("sec-fetch-site", "same-origin")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            app.clone().oneshot(request)
        };
        for site in [
            "http://172.21.9.11",
            "http://172.21.9.11:8012",
            "http://172.21.9.11:48099",
            "http://192.168.3.7:8089",
            "http://localhost:4200",
            "http://127.0.0.1:8012",
            "http://[::1]:9200",
        ] {
            let begin = json!({"origin":site,"path":"/login.html"});
            let denied = post("/v2/start", json!({"origin":site,"path":"/wrong.html"}))
                .await
                .unwrap();
            assert_eq!(denied.status(), StatusCode::FORBIDDEN);
            for valid in [false, true] {
                let reply = post("/v2/start", begin.clone()).await.unwrap();
                assert_eq!(reply.status(), StatusCode::OK);
                let body = to_bytes(reply.into_body(), MAX_FRAME).await.unwrap();
                let pending: Value = serde_json::from_slice(&body).unwrap();
                assert!(pending.get("health").is_none() && pending.get("loginPublicKey").is_none());
                let digest = pending["siteContext"].as_str().unwrap();
                let message = format!("DPA-WINDOW-SITE-V1\0{site}\0/login.html\0{digest}");
                let signature: Signature =
                    if valid { &signer } else { &recipient }.sign(message.as_bytes());
                let request = json!({"handle":pending["handle"],"signature":URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes())});
                let reply = post("/v2/authorize", request.clone()).await.unwrap();
                if valid {
                    assert_eq!(reply.status(), StatusCode::OK);
                    let body = to_bytes(reply.into_body(), MAX_FRAME).await.unwrap();
                    let ready: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(ready["health"]["deviceContext"], digest);
                    assert_eq!(ready["loginPublicKey"], profile["window"]["loginPublicKey"]);
                } else {
                    assert_eq!(reply.status(), StatusCode::FORBIDDEN);
                }
                let repeated = post("/v2/authorize", request).await.unwrap();
                assert_eq!(repeated.status(), StatusCode::FORBIDDEN);
            }
        }
    }

    #[tokio::test]
    #[cfg(target_os = "macos")]
    async fn window_health_distinguishes_running_from_existing_key_verification() {
        let server = server(true);
        let frame = serde_json::to_vec(&json!({
            "id":1, "origin":"https://ncc.example.test", "operation":"health",
            "deviceContext":URL_SAFE_NO_PAD.encode([0u8;32])
        }))
        .unwrap();
        let browser = server.reply(serde_json::from_slice(&frame).unwrap());
        assert_eq!(browser["data"]["status"], "running");
        assert!(browser["data"].get("servicePid").is_none());
        assert!(browser["data"].get("installKeyVerified").is_none());

        let (mut client, peer) = tokio::io::duplex(1024);
        let task = tokio::spawn(process(peer, server.clone()));
        client.write_all(&server.profile_hash).await.unwrap();
        client.write_u32_le(frame.len() as u32).await.unwrap();
        client.write_all(&frame).await.unwrap();
        let reply: Value =
            serde_json::from_slice(&read_frame(&mut client, MAX_RESPONSE).await.unwrap()).unwrap();
        assert_eq!(reply["data"]["servicePid"], std::process::id());
        assert_eq!(reply["data"]["installKeyVerified"], false);
        client.write_u8(1).await.unwrap();
        task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn only_matching_installation_can_use_local_channel() {
        let server = server(false);
        let (mut client, peer) = tokio::io::duplex(1024);
        let task = tokio::spawn(process(peer, server.clone()));
        client.write_all(&[0; 32]).await.unwrap();
        assert!(task.await.unwrap().is_err());

        for (origin, expected) in [
            ("http://10.0.0.1:8012", "running"),
            ("http://10.0.0.1:8013", "origin_denied"),
        ] {
            let (mut client, peer) = tokio::io::duplex(1024);
            let task = tokio::spawn(process(peer, server.clone()));
            let frame = serde_json::to_vec(&json!({
                "id":7, "operation":"health", "origin":origin, "deviceContext":URL_SAFE_NO_PAD.encode([0u8;32])
            })).unwrap();
            client.write_all(&server.profile_hash).await.unwrap();
            client.write_u32_le(frame.len() as u32).await.unwrap();
            client.write_all(&frame).await.unwrap();
            let reply: Value =
                serde_json::from_slice(&read_frame(&mut client, MAX_RESPONSE).await.unwrap())
                    .unwrap();
            assert_eq!(reply["id"], 7);
            assert_eq!(
                reply["data"]["status"].as_str().or(reply["error"].as_str()),
                Some(expected)
            );
            client.write_u8(1).await.unwrap();
            task.await.unwrap().unwrap();
        }
    }
}
