use std::process::ExitCode;
use std::sync::Arc;

use tokio::sync::mpsc;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use snared::allowlist::Allowlist;
use snared::config::DaemonConfig;
use snared::dedupe::DedupeCache;
use snared::nft::{NftTarget, SubprocessNftExecutor};
use snared::server::{bind_unix_socket, build_router, serve_unix, AppState};
use snared::worker::{run_batch_worker, BatchWorkerConfig};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("snared=info")),
        )
        .with_target(false)
        .init();

    let config = match DaemonConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(error = %err, "failed to load configuration");
            return ExitCode::FAILURE;
        }
    };

    let listener = match bind_unix_socket(&config.socket_path, config.socket_mode) {
        Ok(listener) => listener,
        Err(err) => {
            error!(
                path = %config.socket_path.display(),
                mode = format_args!("{:04o}", config.socket_mode),
                error = %err,
                "failed to bind Unix domain socket"
            );
            return ExitCode::FAILURE;
        }
    };

    info!(
        socket = %config.socket_path.display(),
        mode = format_args!("{:04o}", config.socket_mode),
        table = %config.nft_table,
        set_v4 = %config.nft_set_v4,
        set_v6 = %config.nft_set_v6,
        ban_ttl_secs = config.ban_ttl.as_secs(),
        dedupe_cooldown_secs = config.dedupe_cooldown.as_secs(),
        allowlist_entries = config.allowlist.len(),
        "snared listening"
    );

    let (tx, rx) = mpsc::channel(config.channel_capacity);

    let executor = Arc::new(SubprocessNftExecutor::new(
        config.nft_binary.clone(),
        config.nft_timeout,
    ));
    let worker_config = BatchWorkerConfig {
        max_batch_size: config.batch_max_size,
        flush_interval: config.batch_flush_interval,
        target: NftTarget {
            table: config.nft_table.clone(),
            set_v4: config.nft_set_v4.clone(),
            set_v6: config.nft_set_v6.clone(),
        },
    };
    let worker_handle = tokio::spawn(run_batch_worker(rx, executor, worker_config));

    let state = AppState {
        allowlist: Arc::new(Allowlist::new(config.allowlist)),
        dedupe: Arc::new(DedupeCache::new(
            config.dedupe_cooldown,
            config.dedupe_max_entries,
        )),
        tx,
        ban_ttl: config.ban_ttl,
    };

    let app = build_router(state);
    let serve_result = serve_unix(listener, config.socket_path, app, shutdown_signal()).await;

    // App router (holding `tx`) is dropped when `serve_unix` returns, allowing
    // the background worker to flush any remaining queued bans and exit cleanly.
    if let Err(err) = worker_handle.await {
        error!(error = %err, "batch worker task failed");
    }

    match serve_result {
        Ok(()) => {
            info!("snared shut down cleanly");
            ExitCode::SUCCESS
        }
        Err(err) => {
            error!(error = %err, "Unix socket server exited with error");
            ExitCode::FAILURE
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            error!(error = %err, "failed to install Ctrl+C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                error!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received SIGINT, initiating graceful shutdown"),
        _ = terminate => info!("received SIGTERM, initiating graceful shutdown"),
    }
}
