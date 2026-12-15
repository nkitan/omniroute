use dashmap::DashMap;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Instant;

#[derive(Debug, Default)]
pub struct ProxyMetrics {
    pub omni_active_connections: AtomicI64,
    pub omni_bytes_tx: AtomicU64,
    pub omni_auth_failures_total: AtomicU64,
}

impl ProxyMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn inc_active(&self) {
        self.omni_active_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_active(&self) {
        self.omni_active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn add_bytes_tx(&self, bytes: u64) {
        self.omni_bytes_tx.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn inc_auth_failure(&self) {
        self.omni_auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        format!(
            "# TYPE omni_active_connections gauge\nomni_active_connections {}\n\
             # TYPE omni_bytes_tx counter\nomni_bytes_tx {}\n\
             # TYPE omni_auth_failures_total counter\nomni_auth_failures_total {}\n",
            self.omni_active_connections.load(Ordering::Relaxed),
            self.omni_bytes_tx.load(Ordering::Relaxed),
            self.omni_auth_failures_total.load(Ordering::Relaxed),
        )
    }
}

#[derive(Debug, Default)]
pub struct TenantRateLimiter {
    windows: DashMap<String, (Instant, u32)>,
}

impl TenantRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_record(&self, tenant_id: &str, max_rps: u32) -> bool {
        if max_rps == 0 {
            return true;
        }
        let now = Instant::now();
        let mut entry = self
            .windows
            .entry(tenant_id.to_string())
            .or_insert((now, 0));
        if now.duration_since(entry.0).as_secs() >= 1 {
            *entry = (now, 1);
            true
        } else if entry.1 < max_rps {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}
