#![forbid(unsafe_code)]

//! Binary entry point for `corvusd`.

use std::process::ExitCode;

use corvusd::{CorvusConfig, CorvusDaemon};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let config = match CorvusConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(%err, "failed to load corvusd configuration");
            return ExitCode::from(2);
        }
    };

    let daemon = match CorvusDaemon::init(config).await {
        Ok(d) => d,
        Err(err) => {
            error!(%err, "failed to initialize corvusd");
            return ExitCode::from(1);
        }
    };

    if let Some(ref admin) = daemon.bootstrap_admin {
        if let Some(ref token_file) = daemon.config.bootstrap_token_file {
            if let Err(err) =
                corvusd::write_bootstrap_token_file(token_file, &admin.raw_token).await
            {
                error!(%err, path = %token_file.display(), "failed to write bootstrap admin token file");
                return ExitCode::from(1);
            }
            info!(
                principal_id = %admin.principal.id,
                path = %token_file.display(),
                "bootstrapped initial admin principal and wrote token to restricted 0600 file"
            );
        } else if daemon.config.print_bootstrap_token {
            info!(
                principal_id = %admin.principal.id,
                "bootstrapped initial admin principal; export CORVUS_TOKEN with the generated token"
            );
            // Emit token to stderr once during first-run bootstrap so operators can capture it
            // without mixing it into structured JSON log sinks on stdout.
            eprintln!("CORVUS_BOOTSTRAP_TOKEN={}", admin.raw_token);
        } else {
            info!(
                principal_id = %admin.principal.id,
                "bootstrapped initial admin principal (token printing suppressed)"
            );
        }
    }

    if let Err(err) = daemon.run(shutdown_signal()).await {
        error!(%err, "corvusd exited with error");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(true)
        .try_init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
