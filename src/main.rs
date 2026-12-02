//! Production stdio entry point for `cpr.session-isolator`.

use std::process::ExitCode;

use cpr_session_isolator::SessionIsolator;
use gateway_plugin_sdk::client::{PluginSession, SessionConfig};

#[tokio::main]
async fn main() -> ExitCode {
    if let Err(err) = run().await {
        eprintln!("cpr.session-isolator terminated: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let session = PluginSession::accept(
        tokio::io::stdin(),
        tokio::io::stdout(),
        SessionConfig::default(),
    )
    .await?;
    let plugin = SessionIsolator::from_handshake(session.handshake())
        .map_err(|fault| std::io::Error::other(fault.message))?;
    session.run(plugin).await?;
    Ok(())
}
