use ak0_auth::*;
use serde_json::{json, Value};
use std::io::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Request, Response, Server};

fn key(env: &str) -> String {
    format!("vna1.{env}.workspace.app.key.{}", "a".repeat(43))
}
fn server() -> (Server, Client) {
    let server = Server::http("127.0.0.1:0").unwrap();
    let client = Client::with_options(
        key("test"),
        Options {
            origin: format!("http://{}", server.server_addr()),
            timeout: Duration::from_secs(3),
            ..Default::default()
        },
    )
    .unwrap();
    (server, client)
}
fn header<'a>(req: &'a Request, key: &'static str) -> &'a str {
    req.headers()
        .iter()
        .find(|h| h.field.equiv(key))
        .map(|h| h.value.as_str())
        .unwrap_or("")
}
fn receive(server: &Server, path: &str, auth: &str) -> Request {
    let req = server
        .recv_timeout(Duration::from_secs(4))
        .unwrap()
        .expect("missing request");
    assert_eq!(req.url(), format!("/api/v1/{path}"));
    assert_eq!(header(&req, "x-ak0-environment"), "test");
    assert_eq!(header(&req, "authorization"), auth);
    req
}
fn reply(req: Request, status: u16, value: Value) {
    req.respond(Response::from_string(value.to_string()).with_status_code(status))
        .unwrap();
}
fn exchange(server: &Server, token: &str, life: u64) {
    let req = receive(
        server,
        "service-tickets",
        &format!("Bearer {}", key("test")),
    );
    assert_eq!(req.method().as_str(), "POST");
    assert!(header(&req, "idempotency-key").is_empty());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    reply(
        req,
        200,
        json!({"data":{"service_ticket":token,"expires_at":now+life}}),
    );
}
fn invalid(req: Request) {
    reply(
        req,
        401,
        json!({"error":{"code":"SERVICE_TICKET_INVALID"},"request_id":"req-invalid"}),
    );
}

#[tokio::test]
async fn validates_before_exchange() {
    for origin in [PRODUCTION, BOE] {
        for env in ["test", "production"] {
            let client = Client::with_options(
                key(env),
                Options {
                    origin: origin.into(),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(client.environment(), env);
        }
    }
    assert!(Client::new("not-a-key").is_err());
    for origin in [
        "http://customer.test",
        "https://example.test/api",
        "https://user@host.test",
        "https://example.test?test",
        "https://boe-branch.ak0.app",
        "https://boe-foo-ak0-studio.a.workers.dev",
    ] {
        assert!(Client::with_options(
            key("production"),
            Options {
                origin: origin.into(),
                ..Default::default()
            }
        )
        .is_err());
    }
    assert!(Client::with_options(
        key("test"),
        Options {
            environment: Some("production".into()),
            ..Default::default()
        }
    )
    .is_err());
    let (s, c) = server();
    assert!(c.get_user("../bad").await.is_err());
    assert!(c
        .start_email_login(&StartEmailLoginRequest {
            user_id: "test".into(),
            idempotency_key: Some("bad".into())
        })
        .await
        .is_err());
    assert!(s.try_recv().unwrap().is_none());
}

#[tokio::test]
async fn shared_ticket_and_early_renewal() {
    let (s, c) = server();
    let worker = std::thread::spawn(move || {
        reply(
            receive(&s, "health", ""),
            200,
            json!({"data":{"environment":"test"}}),
        );
        exchange(&s, "short", 2500);
        reply(
            receive(&s, "sessions/validate", "Bearer short"),
            200,
            json!({"data":{"active":false}}),
        );
        exchange(&s, "shared", 60000);
        for _ in 0..16 {
            let req = receive(&s, "sessions/validate", "Bearer shared");
            assert!(header(&req, "idempotency-key").is_empty());
            // A keep-alive connection can hold a tiny_http worker while other
            // requests are queued. Its Response API strips Connection headers.
            let body = r#"{"data":{"active":false}}"#;
            let mut writer = req.into_writer();
            write!(
                writer,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            writer.flush().unwrap();
        }
    });
    assert_eq!(c.get_health().await.unwrap().environment, "test");
    let input = ValidateSessionRequest {
        session_token: "example".into(),
    };
    assert!(!c.validate_session(&input).await.unwrap().active);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..16 {
        let client = c.clone();
        let input = input.clone();
        tasks.spawn(async move { assert!(!client.validate_session(&input).await.unwrap().active) });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    worker.join().unwrap();
}

#[tokio::test]
async fn refresh_preserves_write_and_mfa_is_not_a_session() {
    let (s, c) = server();
    let worker = std::thread::spawn(move || {
        let mut previous = None;
        for token in ["old", "new"] {
            exchange(&s, token, 60000);
            let mut req = receive(&s, "sign-ins/password", &format!("Bearer {token}"));
            let id = header(&req, "idempotency-key").to_string();
            assert!(id.len() >= 8);
            let body: Value = serde_json::from_reader(req.as_reader()).unwrap();
            assert_eq!(
                body,
                json!({"user_id":"u","password":"test","session_context":{"browser":"Example"}})
            );
            if let Some(first) = previous {
                assert_eq!(id, first);
            }
            previous = Some(id);
            if token == "old" {
                invalid(req);
            } else {
                reply(
                    req,
                    202,
                    json!({"data":{"status":"mfa_required","methods":["totp"],"next_step":"verify",
                    "continuation_token":"challenge","expires_at":"2026-04-05T00:00:00Z"}}),
                );
            }
        }
        let req = receive(&s, "sign-ins/email/start", "Bearer new");
        assert_eq!(header(&req, "idempotency-key"), "operation-123");
        reply(
            req,
            202,
            json!({"data":{"delivery_status":"queued","challenge_token":"example","expires_at":"later"}}),
        );
    });
    let result = c
        .login_with_password(&LoginWithPasswordRequest {
            user_id: "u".into(),
            password: "test".into(),
            session_context: Some(SessionClientContext {
                browser: Some("Example".into()),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    let LoginResult::MfaRequired(step) = result else {
        panic!("MFA required")
    };
    assert_eq!(step.continuation_token, "challenge");
    let challenge = c
        .start_email_login(&StartEmailLoginRequest {
            user_id: "u".into(),
            idempotency_key: Some("operation-123".into()),
        })
        .await
        .unwrap();
    assert_eq!(challenge.challenge_token, "example");
    worker.join().unwrap();
}

#[tokio::test]
async fn no_replay_or_redirect_and_uncertain_social_link() {
    let (s, c) = server();
    let worker = std::thread::spawn(move || {
        exchange(&s, "first", 60000);
        invalid(receive(&s, "sign-ins/passkey/finish", "Bearer first"));
        exchange(&s, "second", 60000);
        let req = receive(&s, "social/sign-ins/finish", "Bearer second");
        assert!(header(&req, "idempotency-key").is_empty());
        invalid(req);
        exchange(&s, "third", 60000);
        reply(
            receive(&s, "social/links/finish", "Bearer third"),
            200,
            json!({"data":{}}),
        );
        let req = receive(&s, "users/customer", "Bearer third");
        req.respond(
            Response::empty(307)
                .with_header(Header::from_bytes("Location", "/redirected").unwrap()),
        )
        .unwrap();
        assert!(s
            .recv_timeout(Duration::from_millis(100))
            .unwrap()
            .is_none());
    });
    let err = c
        .finish_passkey_login(&FinishPasskeyLoginRequest {
            response: json!({}),
            ..Default::default()
        })
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, "SERVICE_TICKET_INVALID");
    assert_eq!(
        c.finish_social_login(&Default::default())
            .await
            .err()
            .unwrap()
            .request_id
            .as_deref(),
        Some("req-invalid")
    );
    assert_eq!(
        c.finish_social_link(&Default::default())
            .await
            .err()
            .unwrap()
            .code,
        "SOCIAL_LINK_UNCONFIRMED"
    );
    assert_eq!(c.get_user("customer").await.err().unwrap().status, 307);
    worker.join().unwrap();
}

#[tokio::test]
async fn pagination_errors_and_invalid_session() {
    let (s, c) = server();
    let worker = std::thread::spawn(move || {
        exchange(&s, "ticket", 60000);
        let req = receive(
            &s,
            "users?state=active&page_size=4&cursor=a%2Bb%26c",
            "Bearer ticket",
        );
        assert_eq!(req.method().as_str(), "GET");
        reply(
            req,
            200,
            json!({"data":{"users":[],"as_of":null,"next_cursor":null}}),
        );
        reply(
            receive(&s, "sessions/validate", "Bearer ticket"),
            200,
            json!({"data":{"active":true}}),
        );
        let req = receive(&s, "users/u", "Bearer ticket");
        req.respond(
            Response::from_string(r#"{"error":{"code":"RATE_LIMITED"},"request_id":"r1"}"#)
                .with_status_code(429)
                .with_header(Header::from_bytes("Retry-After", "60").unwrap()),
        )
        .unwrap();
    });
    let users = c
        .list_users(&ListUsersRequest {
            state: Some("active".into()),
            page_size: Some(4),
            cursor: Some("a+b&c".into()),
        })
        .await
        .unwrap();
    assert!(users.users.is_empty());
    assert_eq!(
        c.validate_session(&Default::default())
            .await
            .err()
            .unwrap()
            .code,
        "AUTH_RESPONSE_INVALID"
    );
    let err = c.get_user("u").await.err().unwrap();
    assert_eq!(err.retry_after, Some(Duration::from_secs(60)));
    assert_eq!(err.request_id.as_deref(), Some("r1"));
    worker.join().unwrap();
}
