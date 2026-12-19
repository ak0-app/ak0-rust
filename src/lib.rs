//! AK0 server SDK. Keep a client per service key and reuse it across requests.
//! Never ship a service key or return raw authentication results to a browser.

use reqwest::{Method, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::{
    fmt,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Mutex, OnceCell};
use uuid::Uuid;

mod api;
pub use api::*;

pub const PRODUCTION: &str = "https://ak0.app";
pub const BOE: &str = "https://boe.api.ak0.app";

pub struct Options {
    /// Bare HTTPS origin. Only loopback development servers may use HTTP.
    pub origin: String,
    /// Optional guard against selecting a key from the wrong app environment.
    pub environment: Option<String>,
    pub timeout: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            origin: PRODUCTION.into(),
            environment: None,
            timeout: Duration::from_secs(10),
        }
    }
}

/// Errors omit request bodies, response bodies, credentials, and URLs.
#[derive(Debug, Clone)]
pub struct Error {
    pub status: u16,
    pub code: String,
    pub request_id: Option<String>,
    pub retry_after: Option<Duration>,
}

impl Error {
    fn new(status: u16, code: &str) -> Self {
        Self {
            status,
            code: code.into(),
            request_id: None,
            retry_after: None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AK0 {} ({})", self.code, self.status)
    }
}
impl std::error::Error for Error {}

fn id_chars(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn valid_id(s: &str) -> bool {
    (1..=128).contains(&s.len()) && id_chars(s)
}
fn validate_id(id: &str) -> Result<(), Error> {
    if !valid_id(id) {
        return Err(Error::new(0, "INVALID_RESOURCE_ID"));
    }
    Ok(())
}
fn write_key(key: Option<&str>) -> Result<String, Error> {
    match key {
        None => Ok(Uuid::new_v4().to_string()),
        Some(s) if s.len() >= 8 && valid_id(s) => Ok(s.into()),
        _ => Err(Error::new(0, "INVALID_IDEMPOTENCY_KEY")),
    }
}
fn encode(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error::new(0, "INVALID_REQUEST"))
}

fn parse_origin(raw: &str, environment: &str) -> Result<Url, Error> {
    let invalid = || Error::new(0, "INVALID_ORIGIN");
    let url = Url::parse(raw).map_err(|_| invalid())?;
    let host = url.host_str().ok_or_else(invalid)?;
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "[::1]");
    let authority = raw.split_once("://").ok_or_else(invalid)?.1;
    if !(url.scheme() == "https" || url.scheme() == "http" && loopback)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || authority
            .strip_suffix('/')
            .unwrap_or(authority)
            .contains(['/', '@', '\\'])
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || url.port() == Some(0)
    {
        return Err(invalid());
    }
    if host.starts_with("boe-")
        && ((host.contains("-ak0-studio.") && host.ends_with(".workers.dev"))
            || (environment == "production"
                && host.ends_with(".ak0.app")
                && !host.ends_with("-native.ak0.app")))
    {
        return Err(invalid());
    }
    Ok(url)
}

#[derive(Clone, Copy, PartialEq)]
enum Policy {
    Public,
    Normal,
    Once,
    Link,
}

#[derive(Deserialize)]
struct Ticket {
    service_ticket: String,
    expires_at: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

type Exchange = Arc<OnceCell<Result<Ticket, Error>>>;
struct Inner {
    origin: Url,
    environment: String,
    service_key: String,
    http: reqwest::Client,
    refresh_lead: u64,
    exchange: Mutex<Exchange>,
}

/// Cloning a client shares the HTTP pool and the in-flight ticket exchange.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl Client {
    pub fn new(service_key: impl Into<String>) -> Result<Self, Error> {
        Self::with_options(service_key, Options::default())
    }

    pub fn with_options(service_key: impl Into<String>, options: Options) -> Result<Self, Error> {
        let service_key = service_key.into();
        let parts: Vec<_> = service_key.split('.').collect();
        let ["vna1", environment @ ("test" | "production"), workspace, app, key, secret] =
            parts.as_slice()
        else {
            return Err(Error::new(0, "INVALID_SERVICE_KEY"));
        };
        if ![workspace, app, key].iter().all(|id| valid_id(id))
            || secret.len() != 43
            || !id_chars(secret)
        {
            return Err(Error::new(0, "INVALID_SERVICE_KEY"));
        }
        if options
            .environment
            .as_deref()
            .is_some_and(|expected| expected != *environment)
        {
            return Err(Error::new(0, "ENVIRONMENT_MISMATCH"));
        }
        if !(Duration::from_millis(1)..=Duration::from_secs(120)).contains(&options.timeout) {
            return Err(Error::new(0, "INVALID_TIMEOUT"));
        }
        let origin = parse_origin(&options.origin, environment)?;
        let http = reqwest::Client::builder()
            .timeout(options.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| Error::new(0, "HTTP_CLIENT_ERROR"))?;
        Ok(Self {
            inner: Arc::new(Inner {
                origin,
                environment: (*environment).to_owned(),
                service_key,
                http,
                refresh_lead: 4000 + (Uuid::new_v4().as_u128() % 4001) as u64,
                exchange: Mutex::new(Arc::default()),
            }),
        })
    }

    pub fn environment(&self) -> &str {
        &self.inner.environment
    }

    async fn invalidate(&self, used: &Exchange) {
        let mut shared = self.inner.exchange.lock().await;
        if Arc::ptr_eq(&shared, used) {
            *shared = Arc::default();
        }
    }

    async fn ticket(&self) -> Result<(Exchange, String), Error> {
        let shared = {
            let mut slot = self.inner.exchange.lock().await;
            if let Some(Ok(ticket)) = slot.get() {
                if ticket.expires_at <= now_ms() + self.inner.refresh_lead {
                    *slot = Arc::default();
                }
            }
            slot.clone()
        };
        let result = shared
            .get_or_init(|| async {
                let request = self
                    .inner
                    .http
                    .post(self.url("/v1/service-tickets"))
                    .bearer_auth(&self.inner.service_key);
                let ticket: Ticket = send(
                    request,
                    self.environment(),
                    false,
                    &[(200, &["service_ticket", "expires_at"], &[])],
                )
                .await?;
                if ticket.expires_at <= now_ms()
                    || !ticket.service_ticket.bytes().all(|b| b.is_ascii_graphic())
                {
                    return Err(Error::new(502, "AUTH_TICKET_RESPONSE_INVALID"));
                }
                Ok(ticket)
            })
            .await;
        match result {
            Ok(ticket) => Ok((shared.clone(), ticket.service_ticket.clone())),
            Err(e) => {
                self.invalidate(&shared).await;
                Err(e.clone())
            }
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}api{}", self.inner.origin, path)
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        key: Option<String>,
        policy: Policy,
        shapes: &[Shape<'_>],
    ) -> Result<T, Error> {
        let mut retry = policy == Policy::Normal;
        loop {
            let mut request = self.inner.http.request(method.clone(), self.url(path));
            let mut used = None;
            if policy != Policy::Public {
                let (exchange, ticket) = self.ticket().await?;
                request = request.bearer_auth(ticket);
                used = Some(exchange);
            }
            if let Some(ref bytes) = body {
                request = request
                    .header("content-type", "application/json")
                    .body(bytes.clone());
            }
            if let Some(ref value) = key {
                request = request.header("idempotency-key", value);
            }
            let result = send(request, self.environment(), policy == Policy::Link, shapes).await;
            if let (Some(shared), Err(err)) = (used, &result) {
                if err.code == "SERVICE_TICKET_INVALID" {
                    self.invalidate(&shared).await;
                    if retry {
                        retry = false;
                        continue;
                    }
                }
            }
            return result;
        }
    }
}

enum Literal {
    Bool(bool),
    Text(&'static str),
}
type Shape<'a> = (u16, &'a [&'a str], &'a [(&'a str, Literal)]);

fn matches_response(value: &Value, status: u16, shapes: &[Shape<'_>]) -> bool {
    if let Some(items) = value.as_array() {
        return items
            .iter()
            .all(|item| item.is_object() && matches_response(item, status, shapes));
    }
    shapes.iter().any(|(expected, required, constants)| {
        *expected == status
            && value.is_object()
            && required
                .iter()
                .all(|k| !value[k].is_null() && value[k] != "")
            && constants.iter().all(|(k, v)| match v {
                Literal::Bool(b) => value[k] == *b,
                Literal::Text(s) => value[k] == *s,
            })
            && [
                "status",
                "session_token",
                "continuation_token",
                "reauthentication_required",
            ]
            .iter()
            .all(|k| value.get(k).is_none() || required.contains(k))
    })
}

async fn send<T: DeserializeOwned>(
    request: reqwest::RequestBuilder,
    environment: &str,
    link: bool,
    shapes: &[Shape<'_>],
) -> Result<T, Error> {
    let fallback = |code| {
        if link {
            "SOCIAL_LINK_UNCONFIRMED"
        } else {
            code
        }
    };
    let unavailable = || Error::new(503, fallback("AUTH_UNAVAILABLE"));
    let mut response = request
        .header("accept", "application/json")
        .header("x-ak0-environment", environment)
        .send()
        .await
        .map_err(|_| unavailable())?;
    let status = response.status();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .map(Duration::from_secs);
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        if body.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err(Error::new(502, fallback("AUTH_RESPONSE_INVALID")));
        }
        body.extend_from_slice(&chunk);
    }
    let mut envelope: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let request_id = envelope["request_id"].as_str().map(str::to_owned);
    if !status.is_success() {
        let code = envelope["error"]["code"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fallback("AUTH_RESPONSE_ERROR"));
        return Err(Error {
            status: status.as_u16(),
            code: code.into(),
            request_id,
            retry_after,
        });
    }
    let invalid = || Error {
        request_id: request_id.clone(),
        ..Error::new(502, fallback("AUTH_RESPONSE_INVALID"))
    };
    if envelope.get("error").is_some()
        || !matches_response(&envelope["data"], status.as_u16(), shapes)
    {
        return Err(invalid());
    }
    serde_json::from_value(envelope["data"].take()).map_err(|_| invalid())
}
