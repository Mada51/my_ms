use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};
use my_ms::{auth::Auth, config::Config, http, sfu::Sfu};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let mut config = Config::parse();
    let open = config.check_access().unwrap_or_else(|message| {
        Config::command()
            .error(ErrorKind::MissingRequiredArgument, message)
            .exit()
    });
    if !open.is_empty() {
        warn!(
            missing = open.join(", "),
            "anonymous access is enabled for the features whose token is missing"
        );
    }
    let auth = Auth::new(&config).unwrap_or_else(|message| {
        Config::command()
            .error(ErrorKind::InvalidValue, message)
            .exit()
    });
    let listener = tokio::net::TcpListener::bind(config.http_bind).await?;
    let sfu = Sfu::start(config)?;
    info!(http = %listener.local_addr()?, "signaling ready");

    let stopping = sfu.clone();
    axum::serve(listener, http::router(sfu, auth))
        .with_graceful_shutdown(async move {
            stop_signal().await;
            info!("shutting down");
            stopping.shutdown().await;
        })
        .await
}

async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
