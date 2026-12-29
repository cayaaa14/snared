use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tracing::{error, info};

use crate::metrics::Metrics;
use crate::nft::{BanEntry, FirewallBackend, NftTarget};

/// Configuration for the background batching worker.
#[derive(Debug, Clone)]
pub struct BatchWorkerConfig {
    pub max_batch_size: usize,
    pub flush_interval: Duration,
    pub target: NftTarget,
}

/// Consumes ban requests from a bounded `mpsc` channel, batches them by size
/// or flush interval, applies atomic firewall transactions via `backend`,
/// and updates Prometheus metrics.
pub async fn run_batch_worker<B: FirewallBackend + ?Sized>(
    mut rx: mpsc::Receiver<BanEntry>,
    backend: Arc<B>,
    config: BatchWorkerConfig,
    metrics: Arc<Metrics>,
) {
    let max_batch_size = config.max_batch_size.max(1);

    loop {
        let Some(first) = rx.recv().await else {
            break;
        };

        let mut batch = Vec::with_capacity(max_batch_size);
        batch.push(first);

        let mut channel_closed = false;
        if batch.len() < max_batch_size {
            let sleep = tokio::time::sleep(config.flush_interval);
            tokio::pin!(sleep);

            while batch.len() < max_batch_size {
                tokio::select! {
                    biased;
                    maybe_entry = rx.recv() => {
                        match maybe_entry {
                            Some(entry) => batch.push(entry),
                            None => {
                                channel_closed = true;
                                break;
                            }
                        }
                    }
                    _ = &mut sleep => {
                        break;
                    }
                }
            }
        }

        let count = batch.len();
        metrics.dec_queue_depth(count as i64);

        if !batch.is_empty() {
            match backend.ban_batch(&config.target, &batch).await {
                Ok(()) => {
                    metrics.inc_bans(count as u64);
                    metrics.inc_batches_applied();
                    info!(
                        backend = backend.name(),
                        batch_size = count,
                        "applied nftables ban batch"
                    );
                }
                Err(err) => {
                    metrics.inc_nft_errors();
                    error!(
                        backend = backend.name(),
                        batch_size = count,
                        error = %err,
                        "failed to apply nftables ban batch"
                    );
                }
            }
        }

        if channel_closed {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Mutex;

    use super::*;
    use crate::nft::{NftCliBackend, NftError, NftExecutor};

    #[derive(Default)]
    struct RecordingExecutor {
        scripts: Mutex<Vec<String>>,
    }

    impl NftExecutor for RecordingExecutor {
        fn apply<'a>(
            &'a self,
            script: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
            self.scripts.lock().unwrap().push(script.to_string());
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn batches_multiple_dual_stack_bans_into_single_transaction() {
        let (tx, rx) = mpsc::channel(16);
        let executor = Arc::new(RecordingExecutor::default());
        let backend = Arc::new(NftCliBackend::with_executor(Arc::clone(&executor)));
        let metrics = Arc::new(Metrics::new());
        let worker_cfg = BatchWorkerConfig {
            max_batch_size: 4,
            flush_interval: Duration::from_millis(50),
            target: NftTarget {
                table: "snared".to_string(),
                chain: "input".to_string(),
                set_v4: "blocked_v4".to_string(),
                set_v6: "blocked_v6".to_string(),
            },
        };

        let worker = tokio::spawn(run_batch_worker(
            rx,
            backend,
            worker_cfg,
            Arc::clone(&metrics),
        ));

        metrics.inc_queue_depth();
        tx.send(BanEntry {
            ip: "203.0.113.1".parse().unwrap(),
            ttl: Duration::from_secs(3600),
        })
        .await
        .unwrap();
        metrics.inc_queue_depth();
        tx.send(BanEntry {
            ip: "2001:db8::2".parse().unwrap(),
            ttl: Duration::from_secs(3600),
        })
        .await
        .unwrap();

        drop(tx);
        worker.await.unwrap();

        let scripts = executor.scripts.lock().unwrap();
        assert_eq!(scripts.len(), 1);
        assert!(scripts[0].contains("blocked_v4 { 203.0.113.1 timeout 3600s }"));
        assert!(scripts[0].contains("blocked_v6 { 2001:db8::2 timeout 3600s }"));
        assert_eq!(metrics.bans_total(), 2);
        assert_eq!(metrics.queue_depth(), 0);
        assert_eq!(metrics.nft_errors_total(), 0);
    }
}
