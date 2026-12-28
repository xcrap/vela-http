// Counts are per server run. Snapshotting never blocks a connection.
use super::State;
use http::StatusCode;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
pub struct Metrics {
    pub accepted: AtomicU64,
    pub requests: AtomicU64,
    pub rejected: AtomicU64,
    pub timeouts: AtomicU64,
    pub errors: AtomicU64,
}

impl Metrics {
    pub fn reject(&self, status: StatusCode) {
        self.rejected.fetch_add(1, Relaxed);
        if status == StatusCode::REQUEST_TIMEOUT {
            self.timeouts.fetch_add(1, Relaxed);
        }
    }

    pub fn handshake_failure(&self, timed_out: bool) {
        self.reject(if timed_out {
            StatusCode::REQUEST_TIMEOUT
        } else {
            StatusCode::BAD_REQUEST
        });
    }
}

impl State {
    pub fn snapshot(&self) -> String {
        let metrics = &self.metrics;
        format!(
            r#"{{"connections":{},"accepted":{},"requests":{},"active":{},"rejected":{},"timeouts":{},"errors":{}}}"#,
            self.limits.connections - self.connections.available_permits(),
            metrics.accepted.load(Relaxed),
            metrics.requests.load(Relaxed),
            self.worker_count - self.workers.available_permits(),
            metrics.rejected.load(Relaxed),
            metrics.timeouts.load(Relaxed),
            metrics.errors.load(Relaxed),
        )
    }
}
