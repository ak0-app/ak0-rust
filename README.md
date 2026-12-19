# AK0 Auth for Rust

异步服务端 SDK，使用 Tokio 和 reqwest。服务密钥、短期票据、会话令牌和 MFA 续步只保存在后端。每个应用环境创建一个 `Client`，克隆时共享连接池和票据缓存。

## 通过 Git 标签安装

在服务端项目的 Cargo.toml 添加以下依赖。Git 标签可以直接安装，不依赖 crates.io 上的同名包。

```toml
[dependencies]
ak0-auth = { git = "https://github.com/ak0-app/ak0-rust.git", tag = "v1.0.1" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## 本地接入

把整个 `sdk-rust` 目录放到应用的 `vendor/sdk-rust`。可以直接通过 Cargo 路径依赖使用。首次构建需要能获取 Cargo 依赖。

```toml
[dependencies]
ak0-auth = { path = "vendor/sdk-rust" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

在 Studio 创建 Sandbox 应用。通过服务端密钥管理器提供带 `auth:challenge` 权限的 `AK0_APP_SERVICE_KEY`。在 SDK 目录执行 `cargo run --locked --example readiness`，验证换票和发信配置。这个示例不发邮件，`not_checked` 表示尚未验证实际送达。

默认连接生产平台 `https://ak0.app`。使用 BOE 平台签发的密钥时，示例从 `AK0_API_ORIGIN` 读取 `https://boe.api.ak0.app`，业务代码用 `Client::with_options` 指定 `Options { origin: ak0_auth::BOE.into(), ..Default::default() }`。SDK 自动添加 `/api/v1`。Sandbox 和 Live 分别由密钥里的 `test` 和 `production` 决定，可用 `Options.environment` 要求精确匹配。单次 HTTP 请求默认超时 10 秒。

## 登录与会话

```rust
use ak0_auth::{Client, Error, LoginResult, LoginWithPasswordRequest, ValidateSessionRequest};

async fn sign_in(client: &Client, user_id: String, password: String) -> Result<LoginResult, Error> {
    client.login_with_password(&LoginWithPasswordRequest {
        user_id, password, ..Default::default()
    }).await
}

async fn current_user(client: &Client, session_token: String) -> Result<Option<String>, Error> {
    let state = client.validate_session(&ValidateSessionRequest { session_token }).await?;
    Ok(if state.active { state.user_id } else { None })
}
```

服务启动时用 `Client::new(std::env::var("AK0_APP_SERVICE_KEY")?)?` 初始化。登录要求 `auth:login`，会话检查要求 `sessions:validate`。传入应用分配的稳定用户 ID。邮箱登录先从自己的邮箱目录查到该 ID。

- `LoginResult::Authenticated(session)` 表示登录完成。把 `session.session_token` 存入服务端会话，向客户端发自己的会话标识。
- `LoginResult::MfaRequired(step)` 要求继续验证或绑定。按 `step.next_step` 和 `step.methods` 展示可用方式。将 `step.continuation_token` 绑定到当前登录流程。TOTP 验证使用 `verify_totp`。
- 注册使用 `start_registration` 和 `finish_registration`，要求 `auth:register`。请求同时签发会话时设置 `issue_session: Some(true)` 并授予 `auth:login`。仅在返回的 `status.as_deref() == Some("authenticated")` 时建立会话。
- 邮箱验证码登录使用 `start_email_login` 和 `finish_email_login`。会话续期和撤销使用 `refresh_session`、`revoke_session`，分别需要 `sessions:refresh`、`sessions:revoke`。

## 错误与重试

`Error` 提供 `status`、`code`、`request_id` 和可选的 `retry_after`。本地参数错误的状态为 0。限流时按返回时间等待。带幂等键的写操作默认生成新键。如果准备在失败后核对或重试，首次调用就指定 `idempotency_key: Some(...)`，相同请求复用同一个键。键长 8 至 128，只允许 ASCII 字母、数字、下划线和连字符。

SDK 只在收到 `SERVICE_TICKET_INVALID` 时对允许重试的操作重新换票并重试一次。Passkey 完成步骤、社交登录或注册完成、绑定完成和解绑不自动重放。收到 `SOCIAL_LINK_UNCONFIRMED` 时用原用户 ID 和操作 ID 调用 `get_user_operation` 对账。WebAuthn 的 `public_key` 和 `response` 使用 `serde_json::Value` 传递，保留扩展字段。

本地执行 `cargo test --locked` 使用回环模拟服务。执行 `cargo doc --no-deps` 查看完整方法和权限。字段定义见 [OpenAPI](https://ak0.app/docs/openapi.json)。
