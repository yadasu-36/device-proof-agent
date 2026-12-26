#![cfg_attr(
    all(target_os = "windows", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use std::collections::BTreeSet;
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Parser;
use p256::ecdsa::VerifyingKey;
use p256::pkcs8::DecodePublicKey;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;
use tower_http::cors::CorsLayer;
use tracing::{error, info};

use device_proof_agent::diagnostics as log;
use device_proof_agent::envelope::{SealedProof, recipient_hash};
use device_proof_agent::updates::{UpdateConfig, UpdateManager};
use device_proof_agent::{ChallengeAction, DeviceAgent, ProofError, SignedChallenge};
use platform::PlatformStore;

mod broker;
mod deployment;
mod install_state;
mod installation;
mod native;
mod pairing;
mod platform;
#[cfg(windows)]
mod service;
mod transport;

const LOCAL_ADDRESS: &str = "127.0.0.1:47321";
const MAX_REQUESTS_PER_MINUTE: u32 = 60;

#[derive(Parser)]
#[command(version, about = "Device Proof Agent")]
struct Options {
    #[cfg(windows)]
    #[arg(long, requires = "config", conflicts_with_all = ["check_config", "check_updates", "install_update", "check_service", "check_certificate", "check_port"])]
    service: bool,
    #[cfg(windows)]
    #[arg(long, exclusive = true, value_enum)]
    service_trust: Option<service::Trust>,
    #[arg(long, requires = "config", conflicts_with_all = ["check_config", "check_updates", "install_update"])]
    check_service: Option<PathBuf>,
    #[arg(long, requires = "check_config")]
    check_upgrade: Option<PathBuf>,
    #[arg(long, exclusive = true)]
    check_certificate: Option<PathBuf>,
    #[arg(long, exclusive = true)]
    check_renewal: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    #[arg(long, exclusive = true)]
    restore_tls: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    #[arg(long, exclusive = true)]
    commit_tls: bool,
    #[cfg(target_os = "macos")]
    #[arg(long, exclusive = true)]
    check_device_key: bool,
    #[cfg(target_os = "macos")]
    #[arg(long, exclusive = true)]
    check_device_key_unattended: bool,
    #[arg(long, exclusive = true)]
    check_port: bool,
    #[arg(long)]
    config: Option<PathBuf>,
    #[arg(long)]
    check_config: bool,
    #[arg(long, conflicts_with = "check_config")]
    check_updates: bool,
    #[arg(long, conflicts_with_all = ["check_config", "check_updates"])]
    install_update: bool,
    #[arg(long, value_name = "PUBLIC_CERTIFICATE", conflicts_with_all = ["config", "check_config", "check_updates", "install_update", "remove_tls"])]
    init_tls: Option<PathBuf>,
    #[arg(long, requires = "init_tls")]
    renew_tls: bool,
    #[arg(long, conflicts_with_all = ["config", "check_config", "check_updates", "install_update"])]
    remove_tls: bool,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AgentConfig {
    allowed_origins: BTreeSet<String>,
    challenge_public_key: String,
    proof_encryption_public_key: String,
    #[serde(default)]
    updates: Option<UpdateConfig>,
}

impl AgentConfig {
    fn load(options: &Options) -> Result<Self, Box<dyn std::error::Error>> {
        if let Some(path) = &options.config {
            let bytes = std::fs::read(path)?;
            if bytes.len() > 16 * 1024 {
                return Err("configuration exceeds 16 KiB".into());
            }
            return Ok(serde_json::from_slice(&bytes)?);
        }
        Ok(Self {
            allowed_origins: env::var("DPA_ALLOWED_ORIGINS")?
                .split(',')
                .map(str::trim)
                .filter(|origin| !origin.is_empty())
                .map(str::to_owned)
                .collect(),
            challenge_public_key: env::var("DPA_CHALLENGE_PUBLIC_KEY")?,
            proof_encryption_public_key: env::var("DPA_PROOF_ENCRYPTION_PUBLIC_KEY")?,
            updates: None,
        })
    }

    fn into_state(self) -> Result<AppState, Box<dyn std::error::Error>> {
        let parse = |encoded: &str| -> Result<VerifyingKey, Box<dyn std::error::Error>> {
            Ok(VerifyingKey::from_public_key_der(
                &URL_SAFE_NO_PAD.decode(encoded)?,
            )?)
        };
        let key = parse(&self.challenge_public_key)?;
        let recipient = parse(&self.proof_encryption_public_key)?;
        if key == recipient {
            return Err("use independent signing and encryption keys".into());
        }
        let mut state = app_state(self.allowed_origins, key, recipient)?;
        if let Some(updates) = self.updates {
            let release = parse(&updates.release_public_key)?;
            if release == key || release == recipient {
                return Err("use a separate public key for software releases".into());
            }
            state.updates = Some(Arc::new(UpdateManager::new(
                updates,
                env!("CARGO_PKG_VERSION").parse()?,
            )?));
        }
        Ok(state)
    }
}

#[derive(Clone)]
struct AppState {
    agent: Arc<DeviceAgent<PlatformStore>>,
    recipient: VerifyingKey,
    proof_key_hash: String,
    allowed_origins: Arc<BTreeSet<String>>,
    signing_workers: Arc<Semaphore>,
    request_window: Arc<Mutex<RequestWindow>>,
    updates: Option<Arc<UpdateManager>>,
}

struct RequestWindow {
    started_at: Instant,
    request_count: u32,
}

impl RequestWindow {
    fn accept(&mut self) -> bool {
        if self.started_at.elapsed() >= Duration::from_secs(60) {
            self.started_at = Instant::now();
            self.request_count = 0;
        }
        if self.request_count >= MAX_REQUESTS_PER_MINUTE {
            return false;
        }
        self.request_count += 1;
        true
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProveRequest {
    challenge: SignedChallenge,
}

fn initialize_diagnostics() {
    #[cfg(target_os = "macos")]
    if unsafe { libc::geteuid() } == 0 {
        log::initialize(std::path::Path::new("/Library/Logs/DeviceProofAgent"));
    }
    #[cfg(windows)]
    if let Ok(executable) = env::current_exe() {
        if let Some(directory) = executable.parent() {
            log::initialize(&directory.join("Logs"));
        }
    }
}

// Keep installer messages on the same retention schedule as the service. The
// installer can select an event, but cannot supply text, a path or a log level.
fn installer_event(name: &str) -> bool {
    match name {
        "begin" => log::ok("install", "started"),
        "registered" => log::ok("install", "service_registered"),
        "complete" => log::ok("install", "completed"),
        "pending_authorization" => log::ok("install", "awaiting_authorization"),
        "configure" => log::fail("install", "configuration_failed"),
        "stop" => log::fail("install", "service_stop_failed"),
        "files" => log::fail("install", "file_update_failed"),
        "port" => log::fail("install", "port_check_failed"),
        "tls" => log::fail("install", "certificate_setup_failed"),
        "permissions" => log::fail("install", "log_permissions_failed"),
        #[cfg(target_os = "macos")]
        "device_access" => log::fail("install", "device_key_authorization_failed"),
        "register" => log::fail("install", "registration_failed"),
        "start" => log::fail("install", "service_start_failed"),
        "self_check" => log::fail("install", "self_check_failed"),
        "rollback" => log::fail("install", "rollback_started"),
        "restore" => log::fail("install", "restore_started"),
        "cleanup" => log::fail("install", "cleanup_failed"),
        "uninstall" => log::ok("uninstall", "started"),
        _ => return false,
    }
    true
}

fn main() {
    initialize_diagnostics();
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--installer-event")) {
        let mut args = env::args_os().skip(2);
        if args.len() != 1
            || !args
                .next()
                .as_deref()
                .and_then(|s| s.to_str())
                .is_some_and(installer_event)
        {
            std::process::exit(1);
        }
        return;
    }
    #[cfg(target_os = "macos")]
    if matches!(
        env::args_os()
            .nth(1)
            .as_deref()
            .and_then(std::ffi::OsStr::to_str),
        Some("--check-device-key" | "--check-device-key-unattended")
    ) {
        std::process::exit(run_device_key_check_command());
    }
    if deployment::SERVICE_MODE.is_some() {
        if broker::entry().is_err() {
            log::fail("agent", "command_failed");
            eprintln!("Device Proof Agent could not verify the configuration or service.");
            std::process::exit(1);
        }
        return;
    }
    // Only a standalone development process may supply its profile at runtime.
    if let Ok(profile) = env::var("DPA_NATIVE_PROFILE") {
        if native::run(&profile).is_err() {
            std::process::exit(1);
        }
        return;
    }
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .init();
    #[cfg(windows)]
    if Options::parse().service {
        if let Err(error) = service::dispatch() {
            log::io_error("service.dispatch", &error);
            error!("Unable to connect to Windows Service Control Manager");
            std::process::exit(1);
        }
        return;
    }
    if run().is_err() {
        log::fail("agent", "command_failed");
        error!("Device Proof Agent stopped");
        std::process::exit(1);
    }
}

#[cfg(target_os = "macos")]
fn run_device_key_check_command() -> i32 {
    let options = match Options::try_parse_from(env::args_os()) {
        Ok(options) if options.check_device_key || options.check_device_key_unattended => options,
        Ok(_) => {
            eprintln!("--check-device-key must be the only command");
            return 2;
        }
        Err(error) => {
            eprintln!("{error}");
            return 2;
        }
    };
    if options.check_device_key_unattended && !platform::disable_keychain_prompts() {
        log::fail("device_key", "interaction_control_failed");
        return 1;
    }
    // This process only runs the bounded probe. Never leave PackageKit waiting
    // indefinitely for a dismissed or inaccessible authorization dialog.
    unsafe { libc::alarm(120) };
    match platform::device_key_self_check() {
        Ok(_) if options.check_device_key_unattended => 0,
        Ok(result) => {
            println!(
                "{}",
                json!({
                    "success": true,
                    "keyStore": platform::KEY_SOURCE,
                    "service": platform::DEVICE_KEY_SERVICE,
                    "account": platform::DEVICE_KEY_ACCOUNT,
                    "publicKeySpki": URL_SAFE_NO_PAD.encode(result.public_key_spki),
                    "publicKeySha256": result.public_key_sha256,
                    "wrappedKeySha256": result.wrapped_key_sha256,
                    "signature": URL_SAFE_NO_PAD.encode(result.signature),
                })
            );
            0
        }
        Err(error) => {
            log::fail("device_key", error.code());
            println!(
                "{}",
                json!({
                    "success": false,
                    "error": error.code(),
                })
            );
            1
        }
    }
}

#[tokio::main]
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let options = Options::parse();
    #[cfg(target_os = "macos")]
    if let Some(path) = options.restore_tls {
        return transport::restore(&path);
    }
    #[cfg(target_os = "macos")]
    if options.commit_tls {
        return transport::clear_backup();
    }
    if let Some(path) = options.check_renewal {
        if !transport::renewal_due(&std::fs::read(path)?)? {
            std::process::exit(2);
        }
        return Ok(());
    }
    #[cfg(windows)]
    if let Some(operation) = options.service_trust {
        return service::manage_trust(operation);
    }
    if let Some(output) = options.init_tls {
        return transport::initialize(&output, options.renew_tls);
    }
    if options.remove_tls {
        return transport::remove();
    }
    if let Some(path) = options.check_certificate {
        return installation::validate_certificate(&std::fs::read(path)?);
    }
    if options.check_port {
        std::net::TcpListener::bind(LOCAL_ADDRESS)
            .inspect_err(|err| log::io_error("https.bind", err))?;
        return Ok(());
    }
    let config = AgentConfig::load(&options).inspect_err(|_| log::fail("config", "read_failed"))?;
    if let Some(previous) = options.check_upgrade.as_ref() {
        installation::validate_upgrade(&config, previous)
            .inspect_err(|_| log::fail("config.upgrade", "incompatible_profile"))?;
    }
    let state = config
        .into_state()
        .inspect_err(|_| log::fail("config", "invalid_profile"))?;
    log::ok("config", "validated");
    if let Some(path) = options.check_service {
        return installation::verify_service(&state.allowed_origins, &path)
            .await
            .inspect(|_| log::ok("self_check", "passed"))
            .inspect_err(|_| log::fail("self_check", "failed"));
    }
    if options.check_config {
        info!("Device Proof Agent configuration is valid");
        return Ok(());
    }
    if options.check_updates || options.install_update {
        let updater = state
            .updates
            .as_ref()
            .ok_or("configure updates before checking for releases")?;
        let status = updater
            .check()
            .await
            .inspect_err(|_| log::fail("updates", "check_failed"))?;
        info!("Signed update check completed");
        log::ok("updates", "checked");
        if options.install_update {
            if let Some(version) = status.available_version {
                updater
                    .install(&version)
                    .await
                    .inspect_err(|_| log::fail("updates", "install_failed"))?;
                log::ok("updates", "installer_launched");
            }
        }
        return Ok(());
    }
    log::ok("service", "starting");
    #[cfg(windows)]
    let tls = if options.service {
        let home = std::env::current_exe()?
            .parent()
            .ok_or("missing installation path")?
            .to_owned();
        transport::load_service(&home.join("transport"))
            .inspect_err(|_| log::fail("tls", "load_failed"))?
    } else {
        transport::load().inspect_err(|_| log::fail("tls", "load_failed"))?
    };
    #[cfg(not(windows))]
    let tls = transport::load().inspect_err(|_| log::fail("tls", "load_failed"))?;
    if let Some(updater) = state.updates.clone() {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(24 * 60 * 60));
            loop {
                interval.tick().await;
                if updater.check().await.is_err() {
                    log::fail("updates", "check_failed");
                    info!("Scheduled update check could not complete");
                }
            }
        });
    }
    let app = router(state)?;
    let address: SocketAddr = LOCAL_ADDRESS.parse()?;
    let listener =
        std::net::TcpListener::bind(address).inspect_err(|err| log::io_error("https.bind", err))?;
    listener.set_nonblocking(true)?;
    let handle = axum_server::Handle::new();
    let server = axum_server::from_tcp_rustls(listener, tls)?.handle(handle.clone());
    #[cfg(windows)]
    if options.service {
        service::running()?;
    }
    tokio::spawn(async move {
        shutdown_signal().await;
        handle.graceful_shutdown(Some(Duration::from_secs(10)));
    });
    log::maintain_while_serving();
    log::ok("service", "https_running");
    info!("Device Proof Agent listening on HTTPS loopback");
    server
        .serve(app.into_make_service())
        .await
        .inspect_err(|_| log::fail("service", "https_failed"))?;
    log::ok("service", "stopped");
    Ok(())
}

fn app_state(
    allowed_origins: BTreeSet<String>,
    key: VerifyingKey,
    recipient: VerifyingKey,
) -> Result<AppState, ProofError> {
    let agent = Arc::new(DeviceAgent::new(
        allowed_origins.iter().cloned(),
        key,
        PlatformStore,
    )?);
    Ok(AppState {
        agent,
        recipient,
        proof_key_hash: recipient_hash(&recipient)?,
        allowed_origins: Arc::new(allowed_origins),
        signing_workers: Arc::new(Semaphore::new(1)),
        request_window: Arc::new(Mutex::new(RequestWindow {
            started_at: Instant::now(),
            request_count: 0,
        })),
        updates: None,
    })
}

fn router(state: AppState) -> Result<Router, axum::http::header::InvalidHeaderValue> {
    let origins: Vec<HeaderValue> = state
        .allowed_origins
        .iter()
        .map(|origin| origin.parse())
        .collect::<Result<_, _>>()?;
    Ok(Router::new()
        .route("/v1/health", get(health))
        .route("/v1/device/capabilities", get(capabilities))
        .route("/v1/device/prove", post(prove))
        .route("/v1/update/status", get(update_status))
        .route("/v1/update/check", post(check_update))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(
            CorsLayer::new()
                .allow_origin(origins)
                .allow_methods([Method::GET, Method::POST])
                .allow_headers([CONTENT_TYPE]),
        )
        .layer(middleware::from_fn_with_state(state.clone(), guard_request))
        .with_state(state))
}

async fn health() -> Json<serde_json::Value> {
    Json(
        json!({ "status": "running", "version": env!("CARGO_PKG_VERSION"), "deviceSigningReady": platform::signing_ready() }),
    )
}

async fn capabilities(State(state): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "protocolVersion": 1,
        "platform": env::consts::OS,
        "architecture": env::consts::ARCH,
        "deviceKeyStore": platform::key_source(),
        "hardwareIdentity": platform::HARDWARE_SOURCE,
        "macAddressCollection": platform::MAC_SOURCE,
        "nativeConsentUi": true,
        "firstBindRequiresConfirmation": ChallengeAction::FirstBind.requires_confirmation(),
        "proofEncryption": "HPKE-P256-HKDF-SHA256-AES256GCM",
        "hardwareAttestation": "not_implemented",
        "signedUpdates": state.updates.is_some(),
        "productionReady": false
    }))
}

async fn update_status(State(state): State<AppState>) -> Response {
    match &state.updates {
        Some(updater) => Json(updater.status().await).into_response(),
        None => api_error(StatusCode::SERVICE_UNAVAILABLE, "updates_not_configured"),
    }
}

async fn check_update(State(state): State<AppState>) -> Response {
    let Some(updater) = &state.updates else {
        return api_error(StatusCode::SERVICE_UNAVAILABLE, "updates_not_configured");
    };
    match updater.check().await {
        Ok(status) => Json(status).into_response(),
        Err(_) => api_error(StatusCode::BAD_GATEWAY, "signed_update_check_failed"),
    }
}

async fn prove(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<ProveRequest>,
) -> Response {
    if request.challenge.claims.proof_key_hash != state.proof_key_hash {
        return api_error(StatusCode::UNAUTHORIZED, "invalid_server_challenge");
    }
    let origin = headers
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let Ok(permit) = Arc::clone(&state.signing_workers).try_acquire_owned() else {
        return api_error(StatusCode::TOO_MANY_REQUESTS, "agent_busy");
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let result = state
            .agent
            .prove(&origin, &request.challenge, unix_time)
            .and_then(|proof| SealedProof::encrypt(&proof, &state.recipient));
        if let Err(error) = &result {
            log::proof_error(error);
        }
        match &result {
            Ok(_) => {
                log::ok("proof", "encrypted");
                platform::record_proof_result(true);
            }
            Err(
                ProofError::KeyStoreUnavailable
                | ProofError::HardwareUnavailable
                | ProofError::Envelope,
            ) => platform::record_proof_result(false),
            _ => {}
        }
        result
    })
    .await;
    match result {
        Ok(Ok(proof)) => Json(proof).into_response(),
        Ok(Err(ProofError::OriginDenied)) => api_error(StatusCode::FORBIDDEN, "origin_denied"),
        Ok(Err(ProofError::UserDenied)) => api_error(StatusCode::FORBIDDEN, "user_denied"),
        Ok(Err(ProofError::InvalidServerSignature)) => {
            api_error(StatusCode::UNAUTHORIZED, "invalid_server_challenge")
        }
        Ok(Err(ProofError::InvalidChallenge)) => {
            api_error(StatusCode::BAD_REQUEST, "invalid_challenge")
        }
        Ok(Err(ProofError::ChallengeReplayed)) => {
            api_error(StatusCode::CONFLICT, "challenge_replayed")
        }
        Ok(Err(ProofError::Busy)) => api_error(StatusCode::TOO_MANY_REQUESTS, "agent_busy"),
        Ok(Err(
            ProofError::KeyStoreUnavailable
            | ProofError::HardwareUnavailable
            | ProofError::ConsentUnavailable,
        )) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "platform_provider_unavailable",
        ),
        Ok(Err(ProofError::Envelope | ProofError::InvalidProof)) | Err(_) => {
            api_error(StatusCode::SERVICE_UNAVAILABLE, "agent_unavailable")
        }
    }
}

async fn guard_request(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let operation = match request.uri().path() {
        "/v1/health" => "https.health",
        "/v1/device/capabilities" => "https.capabilities",
        "/v1/device/prove" => "https.prove",
        "/v1/update/status" => "https.update_status",
        "/v1/update/check" => "https.update_check",
        _ => "https.unknown",
    };
    let host = request
        .headers()
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if request.headers().get_all(HOST).iter().count() != 1
        || !matches!(host, "127.0.0.1:47321" | "localhost:47321")
    {
        return api_error(StatusCode::FORBIDDEN, "loopback_host_required");
    }
    let origin = request
        .headers()
        .get(ORIGIN)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if request.headers().get_all(ORIGIN).iter().count() != 1
        || !state.allowed_origins.contains(origin)
    {
        return api_error(StatusCode::FORBIDDEN, "origin_denied");
    }
    let accepted = state
        .request_window
        .lock()
        .map(|mut window| window.accept())
        .unwrap_or(false);
    if !accepted {
        return api_error(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    }
    let started = Instant::now();
    let mut response = next.run(request).await;
    let error = (!response.status().is_success()).then_some("request_failed");
    log::request(operation, started, error);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn api_error(status: StatusCode, code: &'static str) -> Response {
    log::fail("https", code);
    let mut response = (status, Json(json!({ "error": code }))).into_response();
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::TOO_MANY_REQUESTS {
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("60"));
    }
    response
}

fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = terminate.recv() => {},
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(windows)]
    {
        if service::active() {
            service::wait_for_stop().await;
            return;
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use axum::http::header::{
        ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD,
    };
    use p256::ecdsa::SigningKey;
    use p256::pkcs8::EncodePublicKey;
    use tower::ServiceExt;

    fn state() -> AppState {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        app_state(
            ["https://login.example.test".to_owned()]
                .into_iter()
                .collect(),
            *key.verifying_key(),
            *SigningKey::from_slice(&[9; 32]).unwrap().verifying_key(),
        )
        .unwrap()
    }

    fn request(method: Method, path: &str, body: impl Into<Body>) -> Request {
        Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, LOCAL_ADDRESS)
            .header(ORIGIN, "https://login.example.test")
            .header(CONTENT_TYPE, "application/json")
            .body(body.into())
            .unwrap()
    }

    #[tokio::test]
    async fn reports_encrypted_protocol_and_platform_capabilities() {
        let response = router(state())
            .unwrap()
            .oneshot(request(
                Method::GET,
                "/v1/device/capabilities",
                Body::empty(),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        let value: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(value["productionReady"], false);
        assert_eq!(value["deviceKeyStore"], platform::key_source());
        assert_eq!(value["firstBindRequiresConfirmation"], false);
        assert_eq!(value["proofEncryption"], "HPKE-P256-HKDF-SHA256-AES256GCM");
        let install = router(state())
            .unwrap()
            .oneshot(request(Method::POST, "/v1/update/install", "{}"))
            .await
            .unwrap();
        assert_eq!(install.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn rejects_untrusted_host_and_origin_before_processing() {
        let app = router(state()).unwrap();
        let mut bad_host = request(Method::GET, "/v1/health", Body::empty());
        bad_host.headers_mut().insert(
            HOST,
            HeaderValue::from_static("rebinding.example.test:47321"),
        );
        assert_eq!(
            app.clone().oneshot(bad_host).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
        let mut bad_origin = request(Method::GET, "/v1/health", Body::empty());
        bad_origin.headers_mut().remove(ORIGIN);
        assert_eq!(
            app.oneshot(bad_origin).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn permits_only_configured_cors_origin() {
        let app = router(state()).unwrap();
        let mut preflight = request(Method::OPTIONS, "/v1/device/prove", Body::empty());
        preflight.headers_mut().insert(
            ACCESS_CONTROL_REQUEST_METHOD,
            HeaderValue::from_static("POST"),
        );
        preflight.headers_mut().insert(
            ACCESS_CONTROL_REQUEST_HEADERS,
            HeaderValue::from_static("content-type"),
        );
        let response = app.clone().oneshot(preflight).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[ACCESS_CONTROL_ALLOW_ORIGIN],
            "https://login.example.test"
        );
        let mut denied = request(Method::OPTIONS, "/v1/device/prove", Body::empty());
        denied.headers_mut().insert(
            ORIGIN,
            HeaderValue::from_static("https://attacker.example.test"),
        );
        assert_eq!(
            app.oneshot(denied).await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn rejects_oversized_and_non_json_requests() {
        let app = router(state()).unwrap();
        assert_eq!(
            app.clone()
                .oneshot(request(
                    Method::POST,
                    "/v1/device/prove",
                    " ".repeat(17 * 1024)
                ))
                .await
                .unwrap()
                .status(),
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let mut plain = request(Method::POST, "/v1/device/prove", "{}");
        plain
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert_eq!(
            app.oneshot(plain).await.unwrap().status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
    }

    #[tokio::test]
    async fn rate_limits_before_backend_work() {
        let state = state();
        state.request_window.lock().unwrap().request_count = MAX_REQUESTS_PER_MINUTE;
        let response = router(state)
            .unwrap()
            .oneshot(request(Method::GET, "/v1/health", Body::empty()))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(response.headers().contains_key(RETRY_AFTER));
    }

    #[test]
    fn resets_elapsed_rate_window() {
        let mut window = RequestWindow {
            started_at: Instant::now() - Duration::from_secs(61),
            request_count: MAX_REQUESTS_PER_MINUTE,
        };
        assert!(window.accept());
        assert_eq!(window.request_count, 1);
    }

    #[test]
    fn validates_installer_configuration_and_preserves_exact_origins() {
        let key = SigningKey::from_slice(&[7; 32]).unwrap();
        let document = key.verifying_key().to_public_key_der().unwrap();
        let recipient = SigningKey::from_slice(&[9; 32])
            .unwrap()
            .verifying_key()
            .to_public_key_der()
            .unwrap();
        let mut value = json!({
            "allowedOrigins": ["https://login.example.test"],
            "challengePublicKey": URL_SAFE_NO_PAD.encode(document.as_bytes()),
            "proofEncryptionPublicKey": URL_SAFE_NO_PAD.encode(recipient.as_bytes())
        });
        let config: AgentConfig = serde_json::from_value(value.clone()).unwrap();
        assert!(config.into_state().is_ok());
        value["proofEncryptionPublicKey"] = value["challengePublicKey"].clone();
        assert!(
            serde_json::from_value::<AgentConfig>(value.clone())
                .unwrap()
                .into_state()
                .is_err()
        );
        value
            .as_object_mut()
            .unwrap()
            .remove("proofEncryptionPublicKey");
        assert!(serde_json::from_value::<AgentConfig>(value).is_err());
        let invalid: AgentConfig = serde_json::from_value(json!({
            "allowedOrigins": [],
            "challengePublicKey": URL_SAFE_NO_PAD.encode(document.as_bytes()),
            "proofEncryptionPublicKey": URL_SAFE_NO_PAD.encode(recipient.as_bytes())
        }))
        .unwrap();
        assert!(invalid.into_state().is_err());
    }

    #[test]
    fn parses_cross_platform_installation_paths() {
        for path in [
            "/Library/Application Support/Device Proof Agent/config.json",
            "C:\\Users\\Example\\AppData\\Local\\Device Proof Agent\\config.json",
        ] {
            let options =
                Options::try_parse_from(["device-proof-agent", "--config", path, "--check-config"])
                    .unwrap();
            assert_eq!(options.config, Some(PathBuf::from(path)));
            assert!(options.check_config);
        }
    }
}
