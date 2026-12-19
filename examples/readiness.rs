//! Read-only connectivity check. Requires auth:challenge. Sends no mail.
use ak0_auth::{Client, Options, PRODUCTION};
use std::{env, error::Error};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let client = Client::with_options(
        env::var("AK0_APP_SERVICE_KEY")?,
        Options {
            origin: env::var("AK0_API_ORIGIN").unwrap_or_else(|_| PRODUCTION.into()),
            ..Default::default()
        },
    )?;
    let status = client.get_mail_readiness().await?;
    println!(
        "Environment: {}, OTP enabled: {}, queue: {}, delivery: {}",
        client.environment(),
        status.email_otp_enabled,
        status.queue_binding,
        status.delivery
    );
    Ok(())
}
