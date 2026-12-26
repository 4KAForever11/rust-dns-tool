//! Async Singleflight Query Coalescer.
//!
//! Coalesces concurrent identical DNS queries `(domain, qtype, route_key)` arriving within
//! milliseconds into a single upstream network request, broadcasting the resolved wire packet
//! to every waiting caller.

use dashmap::DashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::broadcast;

pub struct SingleflightGroup<T: Clone + Send + Sync + 'static> {
    flights: DashMap<String, broadcast::Sender<Result<T, String>>>,
    merged_count: AtomicU64,
}

impl<T: Clone + Send + Sync + 'static> Default for SingleflightGroup<T> {
    fn default() -> Self {
        Self::new()
    }
}

struct FlightCleanup<'a, T: Clone + Send + Sync + 'static> {
    map: &'a DashMap<String, broadcast::Sender<Result<T, String>>>,
    key: String,
}

impl<'a, T: Clone + Send + Sync + 'static> Drop for FlightCleanup<'a, T> {
    fn drop(&mut self) {
        self.map.remove(&self.key);
    }
}

impl<T: Clone + Send + Sync + 'static> SingleflightGroup<T> {
    pub fn new() -> Self {
        Self {
            flights: DashMap::new(),
            merged_count: AtomicU64::new(0),
        }
    }

    pub fn merged_count(&self) -> u64 {
        self.merged_count.load(Ordering::Relaxed)
    }

    /// Executes `work` if no identical flight for `key` is active; otherwise awaits the
    /// in-flight leader's result and returns `(result, was_merged)`.
    pub async fn work<F, Fut>(&self, key: &str, work: F) -> (Result<T, String>, bool)
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, String>>,
    {
        // Fast path: check or atomically insert a broadcast channel
        let mut rx_opt = None;
        let tx_leader = {
            use dashmap::mapref::entry::Entry;
            match self.flights.entry(key.to_string()) {
                Entry::Occupied(existing) => {
                    rx_opt = Some(existing.get().subscribe());
                    None
                }
                Entry::Vacant(vacant) => {
                    let (tx, _rx) = broadcast::channel(1);
                    vacant.insert(tx.clone());
                    Some(tx)
                }
            }
        };

        if let Some(mut rx) = rx_opt {
            self.merged_count.fetch_add(1, Ordering::Relaxed);
            let res = match rx.recv().await {
                Ok(val) => val,
                Err(_) => Err("Singleflight 并发合并上游取消".to_string()),
            };
            return (res, true);
        }

        // Leader executes the upstream future with RAII cleanup guard
        let _guard = FlightCleanup {
            map: &self.flights,
            key: key.to_string(),
        };
        let result = work().await;
        if let Some(tx) = tx_leader {
            let _ = tx.send(result.clone());
        }
        (result, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn coalesces_concurrent_identical_queries_into_single_upstream_call() {
        let sf: Arc<SingleflightGroup<String>> = Arc::new(SingleflightGroup::new());
        let calls = Arc::new(AtomicU64::new(0));

        let mut handles = Vec::new();
        for _ in 0..12 {
            let sf_c = Arc::clone(&sf);
            let calls_c = Arc::clone(&calls);
            handles.push(tokio::spawn(async move {
                sf_c.work("www.github.com:1:default", || async move {
                    calls_c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    Ok("20.205.243.168".to_string())
                })
                .await
            }));
        }

        let mut merged_total = 0usize;
        for h in handles {
            let (res, merged) = h.await.unwrap();
            assert_eq!(res.unwrap(), "20.205.243.168");
            if merged {
                merged_total += 1;
            }
        }

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(merged_total, 11);
        assert_eq!(sf.merged_count(), 11);
    }
}
