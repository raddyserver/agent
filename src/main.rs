use std::process::ExitCode;

use clap::Parser;
use raddy_agent::config::AgentConfig;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("raddy_agent=info")),
        )
        .with_target(false)
        .compact()
        .init();

    if let Err(err) = raddy_agent::tls::ring_provider().install_default() {
        eprintln!("failed to initialize TLS provider: {err:?}");
        return ExitCode::FAILURE;
    }

    let config = AgentConfig::parse();
    match raddy_agent::serve(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
