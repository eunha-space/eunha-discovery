use std::path::PathBuf;

use clap::Parser;
use eunha_discovery::{App, Config};

/// A discovery provider for fediverse servers.
#[derive(Parser)]
struct Args {
    /// The configuration file.
    #[arg(long, env = "DISCOVERY_CONFIG", default_value = "discovery.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "eunha_discovery=info".into()),
        )
        .init();
    let config = Config::from_file(&Args::parse().config)?;
    let listener = tokio::net::TcpListener::bind(&config.bind_address).await?;
    let app = App::new(config).await?;
    tracing::info!(address = %listener.local_addr()?, "serving");
    app.serve(listener, async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("listen for SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    })
    .await
}
