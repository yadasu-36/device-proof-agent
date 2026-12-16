//! JSON endpoints are same-origin only. The form-free bridge is exclusively
//! for loopback parents. Remote sites still use an isolated top-level document.
use super::Server;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use device_proof_agent::{ChallengeAction, SignedChallenge};
use rand_core::{OsRng, TryRngCore};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(super) const ADDRESS: &str = "127.0.0.1:47322";
const LOCAL_ORIGIN: &str = "http://127.0.0.1:47322";
const LIFETIME: Duration = Duration::from_secs(300);
const SITE_LIFETIME: Duration = Duration::from_secs(30);

struct Pending {
    origin: String,
    created: Instant,
    unverified_path: Option<String>,
}

impl Pending {
    fn expired(&self) -> bool {
        let ttl = if self.unverified_path.is_some() {
            SITE_LIFETIME
        } else {
            LIFETIME
        };
        self.created.elapsed() >= ttl
    }
}

struct Service {
    server: Arc<Server>,
    pending: Mutex<HashMap<String, Pending>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    origin: String,
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authorize {
    handle: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Complete {
    handle: String,
    challenge: SignedChallenge,
}

fn exact(headers: &HeaderMap, name: &str, expected: &str) -> bool {
    let mut values = headers.get_all(name).iter();
    values.next().is_some_and(|value| value == expected) && values.next().is_none()
}

async fn guard(request: Request, next: Next) -> Response {
    let headers = request.headers();
    let bridge = request.uri().path() == "/bridge";
    let accepted = match request.uri().path() {
        "/verify" => {
            exact(headers, "sec-fetch-mode", "navigate")
                && exact(headers, "sec-fetch-user", "?1")
                && exact(headers, "sec-fetch-dest", "document")
        }
        "/bridge" => {
            exact(headers, "sec-fetch-mode", "navigate")
                && exact(headers, "sec-fetch-dest", "iframe")
        }
        "/verify.js" | "/verify.css" => exact(headers, "sec-fetch-site", "same-origin"),
        "/v2/start" | "/v2/authorize" | "/v2/prove" => {
            exact(headers, "origin", LOCAL_ORIGIN)
                && exact(headers, "sec-fetch-site", "same-origin")
                && exact(headers, "content-type", "application/json")
        }
        _ => false,
    };
    if !accepted || !exact(headers, "host", ADDRESS) || request.uri().query().is_some() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(request).await;
    // /bridge contains no controls, credentials or secrets. It checks the
    // immediate top-level sender's exact loopback origin before starting.
    let policy = if bridge {
        "default-src 'none'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors http:; form-action 'none'"
    } else {
        response
            .headers_mut()
            .insert("x-frame-options", HeaderValue::from_static("DENY"));
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
    };
    for (key, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-resource-policy", "same-origin"),
        ("content-security-policy", policy),
    ] {
        response
            .headers_mut()
            .insert(key, HeaderValue::from_static(value));
    }
    response
}

// The opener only receives this digest. Its preimage stays in the local window.
fn context(handle: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(handle.as_bytes()))
}

type Reply = Result<Json<Value>, StatusCode>;

impl Service {
    fn remember(&self, handle: &str, item: Pending) -> Result<(), StatusCode> {
        let mut pending = self
            .pending
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        pending.retain(|_, entry| !entry.expired());
        if pending.len() >= 64 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        pending.insert(handle.to_owned(), item);
        Ok(())
    }

    fn take(&self, handle: &str) -> Result<Pending, StatusCode> {
        self.pending
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
            .remove(handle)
            .filter(|item| !item.expired())
            .ok_or(StatusCode::FORBIDDEN)
    }
}

async fn start(State(service): State<Arc<Service>>, Json(input): Json<Start>) -> Reply {
    let host = &service.server.host;
    let config = host.window.as_ref().ok_or(StatusCode::FORBIDDEN)?;
    if !host.agent.accepts_origin(&input.origin) || !config.login_paths.contains(&input.path) {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut random = [0; 32];
    OsRng
        .try_fill_bytes(&mut random)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let handle = URL_SAFE_NO_PAD.encode(random);
    let verify = host.agent.requires_site_proof(&input.origin);
    let pending = Pending {
        origin: input.origin,
        created: Instant::now(),
        unverified_path: verify.then_some(input.path),
    };
    if verify {
        // Until NCC proves ownership, do not expose health or enable signing.
        service.remember(&handle, pending)?;
        return Ok(Json(
            json!({"handle":handle, "siteContext":context(&handle)}),
        ));
    }
    ready(service, handle, pending).await
}

async fn authorize(State(service): State<Arc<Service>>, Json(input): Json<Authorize>) -> Reply {
    let mut pending = service.take(&input.handle)?;
    let path = pending
        .unverified_path
        .take()
        .ok_or(StatusCode::FORBIDDEN)?;
    service
        .server
        .host
        .agent
        .verify_site(
            &pending.origin,
            &path,
            &context(&input.handle),
            &input.signature,
        )
        .map_err(|_| StatusCode::FORBIDDEN)?;
    ready(service, input.handle, pending).await
}

async fn ready(service: Arc<Service>, handle: String, pending: Pending) -> Reply {
    let host = &service.server.host;
    let config = host.window.as_ref().ok_or(StatusCode::FORBIDDEN)?;
    let digest = context(&handle);
    let health = host.window_request(&pending.origin, &digest, "health", None);
    let capabilities = host.window_request(&pending.origin, &digest, "capabilities", None);
    let server = service.server.clone();
    let (mut status, features) =
        tokio::task::spawn_blocking(move || (server.reply(health), server.reply(capabilities)))
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    if !status["data"].is_object() || !features["data"].is_object() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    service.remember(&handle, pending)?;
    status["data"]["deviceContext"] = json!(digest);
    Ok(Json(
        json!({"handle": handle, "health":status["data"], "capabilities":features["data"], "loginPublicKey":config.login_public_key}),
    ))
}

async fn complete(State(service): State<Arc<Service>>, Json(input): Json<Complete>) -> Reply {
    let pending = service.take(&input.handle)?;
    let claims = &input.challenge.claims;
    if pending.unverified_path.is_some()
        || claims.origin != pending.origin
        || claims.protocol_version != 2
        || !matches!(
            claims.action,
            ChallengeAction::Login | ChallengeAction::FirstBind
        )
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let request = service.server.host.window_request(
        &pending.origin,
        &context(&input.handle),
        "prove",
        Some(input.challenge),
    );
    tokio::task::spawn_blocking(move || Json(service.server.reply(request)))
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

pub(super) fn router(server: Arc<Server>) -> Router {
    Router::new()
        .route(
            "/bridge",
            get(async || Html(r#"<!doctype html><meta charset="utf-8"><script src="/verify.js" defer></script>"#)),
        )
        .route(
            "/verify",
            get(async || Html(include_str!("../browser/verify.html"))),
        )
        .route(
            "/verify.js",
            get(async || {
                (
                    [("content-type", "text/javascript; charset=utf-8")],
                    include_str!("../browser/verify.js"),
                )
            }),
        )
        .route(
            "/verify.css",
            get(async || {
                (
                    [("content-type", "text/css; charset=utf-8")],
                    include_str!("../browser/verify.css"),
                )
            }),
        )
        .route("/v2/start", post(start))
        .route("/v2/authorize", post(authorize))
        .route("/v2/prove", post(complete))
        .layer(DefaultBodyLimit::max(crate::native::MAX_FRAME))
        .layer(middleware::from_fn(guard))
        .with_state(Arc::new(Service {
            server,
            pending: Mutex::new(HashMap::new()),
        }))
}
