//! Local Asterisk Adapter. Asterisk remains on loopback; the Adapter exposes a
//! small authenticated HTTP/WebSocket surface to VCall and never exposes ARI,
//! AMI or media ports directly.

use crate::ami::{Ami, AmiError, DtmfChannel};
use anyhow::{Context, Result, bail, ensure};
use axum::{
    Json, Router,
    body::Body,
    extract::{
        ConnectInfo, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use futures_util::{SinkExt, StreamExt};
use reqwest::{self, Url};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async_with_config,
    tungstenite::{
        Message as TungsteniteMessage, client::IntoClientRequest, protocol::WebSocketConfig,
    },
};
use uuid::Uuid;

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const AUTH_WINDOW: Duration = Duration::from_secs(60 * 60);
const BLOCK_DURATION: Duration = Duration::from_secs(60 * 60);
const MAX_FAILURES: u32 = 3;

#[derive(Default)]
struct Failure {
    started: Option<Instant>,
    count: u32,
    blocked_until: Option<Instant>,
}

struct Adapter {
    secret: String,
    ari_base: Url,
    ari_user: String,
    ari_password: String,
    app_media: Url,
    ami: Ami,
    client: reqwest::Client,
    failures: Mutex<HashMap<IpAddr, Failure>>,
}

impl Adapter {
    /// The public deployment sits behind Cloudflare and Nginx, so the TCP peer
    /// is the local proxy. Only trust forwarding headers from a loopback peer.
    fn source_ip(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        if !peer.ip().is_loopback() {
            return peer.ip();
        }
        ["cf-connecting-ip", "x-real-ip", "x-forwarded-for"]
            .iter()
            .find_map(|name| {
                headers
                    .get(*name)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.split(',').next())
                    .and_then(|value| value.trim().parse::<IpAddr>().ok())
            })
            .unwrap_or_else(|| peer.ip())
    }

    fn authorize(&self, peer: SocketAddr, headers: &HeaderMap) -> Result<(), Response> {
        let provided = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| {
                let (scheme, token) = value.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then_some(token)
            })
            .or_else(|| {
                headers
                    .get("x-adapter-secret")
                    .and_then(|value| value.to_str().ok())
            })
            .unwrap_or_default();
        let mut failures = self
            .failures
            .lock()
            .map_err(|_| auth_response(StatusCode::INTERNAL_SERVER_ERROR, "adapter unavailable"))?;
        let now = Instant::now();
        if failures.len() > 4096 {
            failures.retain(|_, failure| {
                failure
                    .blocked_until
                    .is_some_and(|blocked_until| blocked_until > now)
                    || failure
                        .started
                        .is_some_and(|started| now.duration_since(started) <= AUTH_WINDOW)
            });
        }
        let source = self.source_ip(peer, headers);
        let failure = failures.entry(source).or_default();
        if let Some(blocked_until) = failure.blocked_until {
            if blocked_until > now {
                let seconds = blocked_until.duration_since(now).as_secs().max(1);
                return Err(auth_response_with_retry(
                    StatusCode::TOO_MANY_REQUESTS,
                    "adapter source blocked",
                    seconds,
                ));
            }
            *failure = Failure::default();
        }
        if failure
            .started
            .is_some_and(|started| now.duration_since(started) > AUTH_WINDOW)
        {
            *failure = Failure::default();
        }
        if failure.started.is_none() {
            failure.started = Some(now);
        }
        let matches = provided.as_bytes().ct_eq(self.secret.as_bytes());
        if bool::from(matches) {
            return Ok(());
        }
        failure.count = failure.count.saturating_add(1);
        eprintln!(
            "VCall Adapter rejected secret from {} ({}/{})",
            source, failure.count, MAX_FAILURES
        );
        if failure.count > MAX_FAILURES {
            failure.blocked_until = Some(now + BLOCK_DURATION);
            return Err(auth_response_with_retry(
                StatusCode::TOO_MANY_REQUESTS,
                "adapter source blocked",
                BLOCK_DURATION.as_secs(),
            ));
        }
        Err(auth_response(
            StatusCode::UNAUTHORIZED,
            "invalid adapter secret",
        ))
    }

    fn upstream_url(&self, request_path: &str, query: Option<&str>) -> Result<Url> {
        let suffix = request_path
            .strip_prefix("/ari/")
            .or_else(|| request_path.strip_prefix("/ari"))
            .unwrap_or(request_path)
            .trim_start_matches('/');
        let mut url = self.ari_base.join(suffix)?;
        url.set_query(query);
        Ok(url)
    }

    async fn ari_ws_url(&self, query: Option<&str>) -> Result<Url> {
        let mut url = self.ari_base.join("events")?;
        let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        url.set_scheme(scheme)
            .map_err(|_| anyhow::anyhow!("invalid ARI WebSocket scheme"))?;
        url.set_query(query);
        Ok(url)
    }
}

fn auth_response(status: StatusCode, message: &'static str) -> Response {
    (
        status,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_TYPE, "application/json"),
            (header::WWW_AUTHENTICATE, "Bearer"),
        ],
        json!({"error":message}).to_string(),
    )
        .into_response()
}

fn auth_response_with_retry(status: StatusCode, message: &'static str, seconds: u64) -> Response {
    let mut response = auth_response(status, message);
    if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

async fn health() -> Response {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"app":"vcall-adapter","ready":true})),
    )
        .into_response()
}

async fn ari_proxy(
    State(adapter): State<Arc<Adapter>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request<Body>,
) -> Response {
    if let Err(response) = adapter.authorize(peer, request.headers()) {
        return response;
    }
    let uri = request.uri().clone();
    let method = request.method().clone();
    let headers = request.headers().clone();
    let body = match axum::body::to_bytes(request.into_body(), MAX_BODY_BYTES).await {
        Ok(body) => body,
        Err(_) => return auth_response(StatusCode::BAD_REQUEST, "request body too large"),
    };
    let url = match adapter.upstream_url(uri.path(), uri.query()) {
        Ok(url) => url,
        Err(_) => return auth_response(StatusCode::BAD_GATEWAY, "invalid upstream URL"),
    };
    let mut upstream = adapter
        .client
        .request(method, url)
        .basic_auth(&adapter.ari_user, Some(&adapter.ari_password));
    for (name, value) in &headers {
        if matches!(
            name.as_str(),
            "authorization" | "x-adapter-secret" | "host" | "content-length" | "connection"
        ) {
            continue;
        }
        upstream = upstream.header(name, value);
    }
    let upstream = upstream.body(body).send().await;
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(_) => return auth_response(StatusCode::BAD_GATEWAY, "Asterisk unavailable"),
    };
    let status = upstream.status();
    let headers = upstream.headers().clone();
    let bytes = match upstream.bytes().await {
        Ok(bytes) => bytes,
        Err(_) => return auth_response(StatusCode::BAD_GATEWAY, "Asterisk response failed"),
    };
    let mut response = Response::builder().status(status);
    for (name, value) in &headers {
        if matches!(
            name.as_str(),
            "connection" | "transfer-encoding" | "content-length"
        ) {
            continue;
        }
        response = response.header(name, value);
    }
    response
        .body(Body::from(bytes))
        .unwrap_or_else(|_| auth_response(StatusCode::BAD_GATEWAY, "Asterisk response failed"))
}

async fn ari_events(
    State(adapter): State<Arc<Adapter>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    ws: WebSocketUpgrade,
) -> Response {
    if let Err(response) = adapter.authorize(peer, &headers) {
        return response;
    }
    let Some(upstream_url) = adapter.ari_ws_url(uri.query()).await.ok() else {
        return auth_response(StatusCode::BAD_GATEWAY, "invalid Asterisk events URL");
    };
    ws.on_upgrade(move |client| async move {
        let mut request = match upstream_url.as_str().into_client_request() {
            Ok(request) => request,
            Err(_) => return,
        };
        let credentials = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            format!("{}:{}", adapter.ari_user, adapter.ari_password),
        );
        let Ok(mut auth) = format!("Basic {credentials}").parse::<HeaderValue>() else {
            return;
        };
        auth.set_sensitive(true);
        request.headers_mut().insert(header::AUTHORIZATION, auth);
        let config = WebSocketConfig::default()
            .max_message_size(Some(128 * 1024))
            .max_frame_size(Some(128 * 1024));
        let Ok((upstream, _)) = connect_async_with_config(request, Some(config), true).await else {
            return;
        };
        relay(client, upstream).await;
    })
}

async fn media_proxy(
    State(adapter): State<Arc<Adapter>>,
    uri: axum::http::Uri,
    ws: WebSocketUpgrade,
) -> Response {
    let offers_media = ws.requested_protocols().any(|value| {
        value
            .to_str()
            .is_ok_and(|value| value.split(',').any(|protocol| protocol.trim() == "media"))
    });
    if !offers_media {
        return auth_response(StatusCode::BAD_REQUEST, "media subprotocol required");
    }
    let mut upstream = adapter.app_media.clone();
    upstream.set_query(uri.query());
    ws.protocols(["media"])
        .on_upgrade(move |client| async move {
            let mut request = match upstream.as_str().into_client_request() {
                Ok(request) => request,
                Err(_) => return,
            };
            request.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static("media"),
            );
            let Ok((upstream, _)) = connect_async_with_config(request, None, false).await else {
                return;
            };
            relay(client, upstream).await;
        })
}

async fn relay(mut client: WebSocket, mut upstream: WebSocketStream<MaybeTlsStream<TcpStream>>) {
    loop {
        tokio::select! {
            message = client.recv() => {
                let Some(Ok(message)) = message else { break };
                let forwarded = match message {
                    Message::Text(text) => TungsteniteMessage::Text(text.to_string().into()),
                    Message::Binary(bytes) => TungsteniteMessage::Binary(bytes),
                    Message::Ping(bytes) => TungsteniteMessage::Ping(bytes),
                    Message::Pong(bytes) => TungsteniteMessage::Pong(bytes),
                    Message::Close(frame) => TungsteniteMessage::Close(frame.map(|frame| {
                        tokio_tungstenite::tungstenite::protocol::CloseFrame {
                            code: frame.code.into(),
                            reason: frame.reason.to_string().into(),
                        }
                    })),
                };
                if upstream.send(forwarded).await.is_err() {
                    break;
                }
            }
            message = upstream.next() => {
                let Some(Ok(message)) = message else { break };
                let forwarded = match message {
                    TungsteniteMessage::Text(text) => Message::Text(text.to_string().into()),
                    TungsteniteMessage::Binary(bytes) => Message::Binary(bytes),
                    TungsteniteMessage::Ping(bytes) => Message::Ping(bytes),
                    TungsteniteMessage::Pong(bytes) => Message::Pong(bytes),
                    TungsteniteMessage::Close(frame) => Message::Close(frame.map(|frame| {
                        axum::extract::ws::CloseFrame {
                            code: frame.code.into(),
                            reason: frame.reason.to_string().into(),
                        }
                    })),
                    TungsteniteMessage::Frame(_) => continue,
                };
                if client.send(forwarded).await.is_err() {
                    break;
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct Originate {
    number: String,
    channel_id: Uuid,
    call_id: Uuid,
    context: String,
}

async fn ami_originate(
    State(adapter): State<Arc<Adapter>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    axum::Json(request): axum::Json<Originate>,
) -> Response {
    if let Err(response) = adapter.authorize(peer, &headers) {
        return response;
    }
    match adapter
        .ami
        .originate_adapter(
            &request.number,
            request.channel_id,
            request.call_id,
            &request.context,
        )
        .await
    {
        Ok(pending) => {
            tokio::spawn(async move {
                if let Err(error) = pending.acknowledgement().await {
                    eprintln!(
                        "VCall Adapter originate outcome requires channel reconciliation: {error}"
                    );
                }
            });
            (
                StatusCode::ACCEPTED,
                [(header::CACHE_CONTROL, "no-store")],
                Json(json!({"accepted":true})),
            )
                .into_response()
        }
        Err(AmiError::InvalidInput) => auth_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid originate parameters",
        ),
        Err(AmiError::Rejected) => {
            auth_response(StatusCode::CONFLICT, "Asterisk rejected originate")
        }
        Err(_) => auth_response(StatusCode::BAD_GATEWAY, "Asterisk originate unavailable"),
    }
}

#[derive(Deserialize)]
struct Digit {
    channel_id: String,
    channel_name: String,
    channel_state: String,
    digit: String,
}

async fn ami_digit(
    State(adapter): State<Arc<Adapter>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    axum::Json(request): axum::Json<Digit>,
) -> Response {
    if let Err(response) = adapter.authorize(peer, &headers) {
        return response;
    }
    let mut chars = request.digit.chars();
    let (Some(digit), None) = (chars.next(), chars.next()) else {
        return auth_response(StatusCode::UNPROCESSABLE_ENTITY, "invalid digit");
    };
    match adapter
        .ami
        .send_digit(
            &request.channel_id,
            DtmfChannel {
                id: &request.channel_id,
                name: &request.channel_name,
                state: &request.channel_state,
            },
            digit,
            || true,
        )
        .await
    {
        Ok(()) => (StatusCode::OK, Json(json!({"sent":true}))).into_response(),
        Err(AmiError::InvalidInput) => {
            auth_response(StatusCode::UNPROCESSABLE_ENTITY, "invalid digit")
        }
        Err(AmiError::InactiveChannel) => auth_response(StatusCode::CONFLICT, "channel inactive"),
        Err(AmiError::Rejected) => auth_response(StatusCode::CONFLICT, "Asterisk rejected digit"),
        Err(_) => auth_response(StatusCode::BAD_GATEWAY, "Asterisk digit unavailable"),
    }
}

fn setting(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) if value.trim().is_empty() => Ok(None),
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => bail!("invalid {name}"),
    }
}

fn required(name: &str) -> Result<String> {
    setting(name)?.with_context(|| format!("configure {name}"))
}

fn endpoint(value: &str) -> Result<SocketAddr> {
    value.parse().context("invalid Adapter socket address")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn fixture() -> Adapter {
        Adapter {
            secret: "adapter-secret".into(),
            ari_base: Url::parse("http://127.0.0.1:8088/ari/").unwrap(),
            ari_user: "telephony".into(),
            ari_password: "test".into(),
            app_media: Url::parse("ws://127.0.0.1:18766/media").unwrap(),
            ami: Ami::new(
                "127.0.0.1:5038".parse().unwrap(),
                "ami-secret".into(),
                "ht813-fxo-in".into(),
                "ht813".into(),
                "127.0.0.1:5062".parse().unwrap(),
            )
            .unwrap(),
            client: reqwest::Client::new(),
            failures: Mutex::new(HashMap::new()),
        }
    }

    fn secret(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        headers
    }

    fn status(result: Result<(), Response>) -> StatusCode {
        result.unwrap_err().status()
    }

    #[test]
    fn blocks_a_source_after_the_fourth_failure_and_keeps_failures_across_success() {
        let adapter = fixture();
        let peer: SocketAddr = "127.0.0.2:5000".parse().unwrap();
        assert_eq!(
            status(adapter.authorize(peer, &secret("Bearer wrong"))),
            StatusCode::UNAUTHORIZED
        );
        assert!(
            adapter
                .authorize(peer, &secret("Bearer adapter-secret"))
                .is_ok()
        );
        assert_eq!(
            status(adapter.authorize(peer, &secret("Bearer wrong"))),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status(adapter.authorize(peer, &secret("Bearer wrong"))),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            status(adapter.authorize(peer, &secret("Bearer wrong"))),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            status(adapter.authorize(peer, &secret("Bearer adapter-secret"))),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert!(
            adapter
                .authorize(
                    "127.0.0.3:5000".parse().unwrap(),
                    &secret("Bearer adapter-secret")
                )
                .is_ok()
        );
    }

    #[test]
    fn forwarded_client_ip_is_the_rate_limit_source() {
        let adapter = fixture();
        let peer: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let forwarded = |token: &str, ip: &str| {
            let mut headers = secret(token);
            headers.insert("cf-connecting-ip", HeaderValue::from_str(ip).unwrap());
            headers
        };
        for _ in 0..3 {
            assert_eq!(
                status(adapter.authorize(peer, &forwarded("Bearer wrong", "203.0.113.9"))),
                StatusCode::UNAUTHORIZED
            );
        }
        assert_eq!(
            status(adapter.authorize(peer, &forwarded("Bearer wrong", "203.0.113.9"))),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert!(
            adapter
                .authorize(peer, &forwarded("Bearer adapter-secret", "203.0.113.10"))
                .is_ok()
        );
        assert_eq!(
            status(adapter.authorize(peer, &forwarded("Bearer adapter-secret", "203.0.113.9"))),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    #[test]
    fn accepts_lowercase_bearer_and_the_legacy_header() {
        let adapter = fixture();
        let peer: SocketAddr = "127.0.0.4:5000".parse().unwrap();
        assert!(
            adapter
                .authorize(peer, &secret("bearer adapter-secret"))
                .is_ok()
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-adapter-secret",
            HeaderValue::from_static("adapter-secret"),
        );
        assert!(adapter.authorize(peer, &headers).is_ok());
    }
}

pub async fn run() -> Result<()> {
    let bind: SocketAddr = endpoint(
        setting("VCALL_ADAPTER_BIND")?
            .as_deref()
            .unwrap_or("127.0.0.1:18768"),
    )?;
    let secret = required("VCALL_ADAPTER_SECRET")?;
    ensure!(
        secret.len() <= 512 && secret.bytes().all(|byte| byte.is_ascii_graphic()),
        "invalid Adapter secret"
    );
    let ari_base = Url::parse(&required("VCALL_ADAPTER_ARI_BASE")?)?;
    ensure!(
        matches!(ari_base.scheme(), "http" | "https") && ari_base.path() == "/ari/",
        "Adapter ARI base must end in /ari/"
    );
    let app_media = Url::parse(&required("VCALL_ADAPTER_APP_MEDIA")?)?;
    ensure!(
        matches!(app_media.scheme(), "ws" | "wss"),
        "Adapter app media must be a WebSocket URL"
    );
    let ami = Ami::new(
        endpoint(
            setting("VCALL_ADAPTER_AMI_ADDRESS")?
                .as_deref()
                .unwrap_or("127.0.0.1:5038"),
        )?,
        required("VCALL_ADAPTER_AMI_SECRET")?,
        setting("VCALL_ADAPTER_AMI_INBOUND_ENDPOINT")?.unwrap_or_else(|| "ht813-fxo-in".into()),
        setting("VCALL_ADAPTER_AMI_OUTBOUND_ENDPOINT")?.unwrap_or_else(|| "ht813".into()),
        endpoint(
            setting("VCALL_ADAPTER_AMI_FXO_SIP")?
                .as_deref()
                .unwrap_or("192.168.0.140:5062"),
        )?,
    )?;
    let adapter = Arc::new(Adapter {
        secret,
        ari_base,
        ari_user: required("VCALL_ADAPTER_ARI_USER")?,
        ari_password: required("VCALL_ADAPTER_ARI_PASSWORD")?,
        app_media,
        ami,
        client: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()?,
        failures: Mutex::new(HashMap::new()),
    });
    let app = Router::new()
        .route("/health", get(health))
        .route("/ari", any(ari_proxy))
        .route("/ari/{*path}", any(ari_proxy))
        .route("/ari/events", get(ari_events))
        .route("/ami/originate", post(ami_originate))
        .route("/ami/digit", post(ami_digit))
        .route("/media", get(media_proxy))
        .with_state(adapter);
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}
