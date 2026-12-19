# AK0 Auth for Rust

Use this asynchronous server SDK to register users, sign them in, handle multi-factor authentication (MFA), and manage sessions. The SDK uses Tokio and reqwest.

Keep service keys, service tickets, session tokens, and MFA continuation tokens on the server. Create one `Client` per service key. Clones share the connection pool and ticket cache.

## Install

Add the tagged Git dependency to your application's `Cargo.toml`. You can use this version directly from GitHub.

```toml
[dependencies]
ak0-auth = { git = "https://github.com/ak0-app/ak0-rust.git", tag = "v1.0.1" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

### Use a local copy

To build from a local checkout or the AK0 examples archive, copy the SDK directory to `vendor/sdk-rust` in your project and use a path dependency. Cargo needs access to the dependencies on the first build.

```toml
[dependencies]
ak0-auth = { path = "vendor/sdk-rust" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Check your configuration

1. Create a Sandbox app in AK0 Studio and grant its service key the `auth:challenge` scope.
2. Use your server's secret manager to set `AK0_APP_SERVICE_KEY`.
3. From the SDK directory, run the [readiness example](examples/readiness.rs).

```sh
cargo run --locked --example readiness
```

The example exchanges the key for a service ticket and checks the email configuration. It does not send an email. A delivery status of `not_checked` means actual delivery is unverified.

The default API origin is `https://ak0.app`. For a key issued on BOE, set `AK0_API_ORIGIN=https://boe.api.ak0.app` when running the example. In application code, pass `Options { origin: ak0_auth::BOE.into(), ..Default::default() }` to `Client::with_options`. The SDK appends `/api/v1` and applies a 10-second timeout to each HTTP request.

The service key selects the app environment. Sandbox uses `test` and Live uses `production`. Set `Options.environment` to reject keys for any other environment.

## Sign in and validate a session

Initialize the client at startup with `Client::new(std::env::var("AK0_APP_SERVICE_KEY")?)?`. Password sign-in requires `auth:login` and session validation requires `sessions:validate`. Pass the stable user ID assigned by your application. If a user enters an email address, look up the ID in your own directory first.

```rust
use ak0_auth::{Client, Error, LoginResult, LoginWithPasswordRequest, ValidateSessionRequest};

pub async fn sign_in(
    client: &Client,
    user_id: String,
    password: String,
) -> Result<LoginResult, Error> {
    client
        .login_with_password(&LoginWithPasswordRequest {
            user_id,
            password,
            ..Default::default()
        })
        .await
}

pub async fn current_user(client: &Client, session_token: String) -> Result<Option<String>, Error> {
    let state = client
        .validate_session(&ValidateSessionRequest { session_token })
        .await?;
    Ok(if state.active { state.user_id } else { None })
}
```

Handle both variants of `LoginResult` before granting access.

- For `LoginResult::Authenticated(session)`, store `session.session_token` in a server-side session. Return only your application's session ID to the client.
- For `LoginResult::MfaRequired(step)`, use `step.next_step` and `step.methods` to prompt for enrollment or verification. Bind `step.continuation_token` to the current sign-in attempt. Use `verify_totp` to verify a TOTP code.

## Other authentication flows

| Task | Methods | Required scope |
| --- | --- | --- |
| Register a user | `start_registration`, `finish_registration` | `auth:register` |
| Sign in with an email code | `start_email_login`, `finish_email_login` | `auth:login` |
| Refresh a session | `refresh_session` | `sessions:refresh` |
| Revoke a session | `revoke_session` | `sessions:revoke` |

To request a session during registration, set `issue_session: Some(true)` and also grant `auth:login`. Create the session only when `result.status.as_deref() == Some("authenticated")`. Registration may still require MFA.

## Errors and retries

Inspect `Error.status`, `code`, `request_id`, and the optional `retry_after`. Local validation errors have status `0`. If AK0 rate-limits a request, wait for the indicated interval before retrying.

For writes that support idempotency, the SDK generates a fresh key by default. If you may need to retry a write or check its outcome, set `idempotency_key: Some(...)` on the first attempt and reuse that key for the same request. Keys must contain 8 to 128 ASCII letters, digits, underscores, or hyphens.

On `SERVICE_TICKET_INVALID`, the SDK obtains a new ticket and retries eligible requests once. The SDK does not retry the final step of a passkey flow, social sign-in, social registration, or account linking. It also does not retry unlinking. On `SOCIAL_LINK_UNCONFIRMED`, call `get_user_operation` with the original user and operation IDs to check the outcome.

WebAuthn fields `public_key` and `response` use `serde_json::Value` to preserve extension fields.

## Development

Run `cargo test --locked` against a local mock server. Run `cargo doc --no-deps` to generate the API reference with methods and scopes. See the [OpenAPI specification](https://ak0.app/docs/openapi.json) for field definitions.
