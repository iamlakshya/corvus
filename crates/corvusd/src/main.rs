#![forbid(unsafe_code)]

//! Binary entry point for `corvusd`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::ExitCode;

use corvusd::{
    CorvusConfig, CorvusDaemon, DemoSandboxDir, build_demo_config, print_demo_banner,
    seed_demo_workspace,
};
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliMode {
    Run,
    Demo,
    Version,
    Help,
}

fn parse_cli_args(args: impl IntoIterator<Item = String>) -> Result<CliMode, String> {
    let mut mode = CliMode::Run;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(CliMode::Help),
            "-V" | "--version" => return Ok(CliMode::Version),
            "--demo" => mode = CliMode::Demo,
            other => {
                return Err(format!(
                    "corvusd: unknown argument '{other}'\nRun 'corvusd --help' for usage."
                ));
            }
        }
    }
    Ok(mode)
}

fn print_help() {
    println!(
        "corvusd {} — Corvus headless mail & Agent Mail daemon\n\n\
         USAGE:\n  \
           corvusd [OPTIONS]\n\n\
         OPTIONS:\n  \
           --demo          Boot an isolated ephemeral SQLite demo sandbox seeded with\n  \
                           sample human mail, a pending AI triage approval, and an\n  \
                           isolated Agent Mail swarm (cleaned up on clean shutdown)\n  \
           -V, --version   Print version information and exit\n  \
           -h, --help      Print this help message and exit\n\n\
         KEY ENVIRONMENT VARIABLES:\n  \
           CORVUS_BIND_ADDR              HTTP bind address (default: 127.0.0.1:8080)\n  \
           DATABASE_URL                  sqlite://<path> or postgres://... (default: sqlite://./data/corvus.db)\n  \
           CORVUS_DATA_DIR               Local data & CAS root directory (default: ./data)\n  \
           CORVUS_ROLE                   all | server | worker | mcp (default: all)\n  \
           CORVUS_INITIAL_PRESET         full | standard | triage_and_draft | read_only | agent_mail_only\n  \
           CORVUS_BOOTSTRAP_TOKEN        Optional explicit initial admin Bearer token\n  \
           CORVUS_BOOTSTRAP_TOKEN_FILE   Optional 0600 file path for generated bootstrap token\n  \
           CORVUS_VAULT_KEY_HEX          Optional 64-char hex 32-byte vault master key\n  \
           CORVUS_MCP_TRANSPORT          http | stdio (when CORVUS_ROLE=mcp)",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let mode = match parse_cli_args(std::env::args().skip(1)) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    match mode {
        CliMode::Version => {
            println!("corvusd {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        CliMode::Help => {
            print_help();
            return ExitCode::SUCCESS;
        }
        CliMode::Demo => return run_demo().await,
        CliMode::Run => {}
    }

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

async fn run_demo() -> ExitCode {
    init_tracing();

    let bind_raw =
        std::env::var("CORVUS_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
    let bind_addr: SocketAddr = match bind_raw.parse() {
        Ok(addr) => addr,
        Err(err) => {
            error!(%err, bind = %bind_raw, "invalid CORVUS_BIND_ADDR for --demo mode");
            return ExitCode::from(2);
        }
    };
    let explicit_bootstrap = std::env::var("CORVUS_BOOTSTRAP_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());

    // Declared before `daemon` so `daemon` (and its SQLite handles) drop before the
    // sandbox directory is cleaned up on clean shutdown.
    let sandbox = match DemoSandboxDir::create() {
        Ok(dir) => dir,
        Err(err) => {
            error!(%err, "failed to create demo sandbox temp directory");
            return ExitCode::from(1);
        }
    };

    let config = build_demo_config(sandbox.path(), bind_addr, explicit_bootstrap);
    let daemon = match CorvusDaemon::init(config).await {
        Ok(d) => d,
        Err(err) => {
            error!(%err, "failed to initialize corvusd --demo sandbox");
            return ExitCode::from(1);
        }
    };

    let Some(ref bootstrap_admin) = daemon.bootstrap_admin else {
        error!("corvusd --demo expected a fresh bootstrap admin principal");
        return ExitCode::from(1);
    };

    let summary = match seed_demo_workspace(&daemon.engine, &bootstrap_admin.principal).await {
        Ok(s) => s,
        Err(err) => {
            error!(%err, "failed to seed corvusd --demo workspace");
            return ExitCode::from(1);
        }
    };

    let display_addr = if bind_addr.ip().is_unspecified() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bind_addr.port())
    } else {
        bind_addr
    };
    let base_url = format!("http://{display_addr}");
    print_demo_banner(&base_url, &bootstrap_admin.raw_token, &summary);

    if let Err(err) = daemon.run(shutdown_signal()).await {
        error!(%err, "corvusd --demo exited with error");
        return ExitCode::from(1);
    }

    info!(
        sandbox = %sandbox.path().display(),
        "cleaning up ephemeral demo sandbox directory"
    );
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn cli_arg_parser_handles_demo_version_help_and_unknown() {
        assert_eq!(parse_cli_args(Vec::<String>::new()).unwrap(), CliMode::Run);
        assert_eq!(
            parse_cli_args(["--demo".to_owned()]).unwrap(),
            CliMode::Demo
        );
        assert_eq!(parse_cli_args(["-V".to_owned()]).unwrap(), CliMode::Version);
        assert_eq!(
            parse_cli_args(["--version".to_owned()]).unwrap(),
            CliMode::Version
        );
        assert_eq!(parse_cli_args(["-h".to_owned()]).unwrap(), CliMode::Help);
        assert_eq!(
            parse_cli_args(["--help".to_owned()]).unwrap(),
            CliMode::Help
        );
        assert!(parse_cli_args(["--bogus".to_owned()]).is_err());
    }
}
