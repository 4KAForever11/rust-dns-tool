//! Proactive Alerting Engine with per-key cooldown deduplication.
//!
//! Dispatches high-severity security / availability alerts asynchronously to:
//! - Windows native notification callback (desktop UI / tray balloon)
//! - Generic JSON POST Webhook (DingTalk / Feishu / Slack / Discord / Custom)
//! - Bark push (`https://api.day.app/<key>`)
//! - Server酱 (`https://sctapi.ftqq.com/<SendKey>.send`)

use chrono::Utc;
use dashmap::DashMap;
use rustdns_core::models::{AlertConfig, AlertDispatchRecord};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_ALERT_HISTORY: usize = 200;

pub type NativeNotifyCallback = Arc<dyn Fn(String, String) + Send + Sync>;

pub struct AlertDispatcher {
    cooldowns: DashMap<(String, String), Instant>,
    native_toast_cooldowns: DashMap<String, Instant>,
    history: Mutex<VecDeque<AlertDispatchRecord>>,
    seq: AtomicU64,
    client: reqwest::Client,
}

impl Default for AlertDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

pub fn format_bark_endpoint(bark_base: &str) -> String {
    bark_base.trim().trim_end_matches('/').to_string()
}

pub fn format_serverchan_endpoint(send_key: &str) -> String {
    format!("https://sctapi.ftqq.com/{}.send", send_key.trim())
}

impl AlertDispatcher {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .user_agent("RustDNS-AlertEngine/3.3")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            cooldowns: DashMap::new(),
            native_toast_cooldowns: DashMap::new(),
            history: Mutex::new(VecDeque::with_capacity(MAX_ALERT_HISTORY)),
            seq: AtomicU64::new(1),
            client,
        }
    }

    pub fn history(&self) -> Vec<AlertDispatchRecord> {
        self.history
            .lock()
            .map(|ring| ring.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_history(&self) {
        if let Ok(mut ring) = self.history.lock() {
            ring.clear();
        }
    }

    /// Checks per-`(kind, dedup_key)` cooldown window. Returns `true` if alert should fire now.
    pub fn try_acquire_cooldown(&self, kind: &str, dedup_key: &str, cooldown_secs: u64) -> bool {
        let key = (kind.to_string(), dedup_key.to_ascii_lowercase());
        let now = Instant::now();
        let window = Duration::from_secs(cooldown_secs.max(5));
        if let Some(prev) = self.cooldowns.get(&key) {
            if now.duration_since(*prev) < window {
                return false;
            }
        }
        if self.cooldowns.len() > 2048 {
            self.cooldowns.retain(|_, ts| now.duration_since(*ts) < window);
        }
        self.cooldowns.insert(key, now);
        true
    }

    fn push_record(&self, rec: AlertDispatchRecord) {
        if let Ok(mut ring) = self.history.lock() {
            if ring.len() >= MAX_ALERT_HISTORY {
                ring.pop_front();
            }
            ring.push_back(rec);
        }
    }

    /// Non-blocking alert trigger invoked from the proxy security / health pipeline.
    pub fn trigger_async(
        self: &Arc<Self>,
        cfg: &AlertConfig,
        kind: &str,
        dedup_key: &str,
        title: String,
        body: String,
        native_cb: Option<NativeNotifyCallback>,
    ) {
        if !cfg.enabled {
            return;
        }
        if !self.try_acquire_cooldown(kind, dedup_key, cfg.cooldown_secs) {
            return;
        }
        let me = Arc::clone(self);
        let cfg_c = cfg.clone();
        let kind_s = kind.to_string();
        tokio::spawn(async move {
            let _ = me
                .dispatch_now(&cfg_c, &kind_s, title, body, native_cb)
                .await;
        });
    }

    /// Sends an alert immediately across all configured channels and records the delivery outcome.
    pub async fn dispatch_now(
        &self,
        cfg: &AlertConfig,
        kind: &str,
        title: String,
        body: String,
        native_cb: Option<NativeNotifyCallback>,
    ) -> AlertDispatchRecord {
        let mut channels = Vec::new();
        let mut errors = Vec::new();

        if cfg.windows_toast {
            channels.push("Windows 通知".to_string());
            if let Some(cb) = native_cb {
                // Throttle bursty native OS toast popups per alert kind (15s), except manual test alerts
                let allow_toast = if kind == "test" {
                    true
                } else {
                    let now = Instant::now();
                    let min_gap = Duration::from_secs(15);
                    let ok = self
                        .native_toast_cooldowns
                        .get(kind)
                        .map(|prev| now.duration_since(*prev) >= min_gap)
                        .unwrap_or(true);
                    if ok {
                        self.native_toast_cooldowns.insert(kind.to_string(), now);
                    }
                    ok
                };
                if allow_toast {
                    cb(title.clone(), body.clone());
                }
            }
        }

        let webhook = cfg.webhook_url.trim();
        if webhook.starts_with("https://") || webhook.starts_with("http://") {
            channels.push("Webhook".to_string());
            let payload = serde_json::json!({
                "source": "RustDNS",
                "kind": kind,
                "title": title,
                "body": body,
                "timestamp": Utc::now().to_rfc3339(),
                // Compatibility fields for DingTalk / Feishu / Slack text webhooks
                "msgtype": "text",
                "text": { "content": format!("[RustDNS] {}\n{}", title, body) },
            });
            if let Err(e) = self
                .client
                .post(webhook)
                .json(&payload)
                .send()
                .await
                .and_then(|r| r.error_for_status())
            {
                errors.push(format!("Webhook: {}", e));
            }
        }

        let bark = cfg.bark_url.trim();
        if bark.starts_with("https://") || bark.starts_with("http://") {
            channels.push("Bark".to_string());
            let endpoint = format_bark_endpoint(bark);
            let payload = serde_json::json!({
                "title": format!("RustDNS · {}", title),
                "body": body,
                "group": "RustDNS",
            });
            if let Err(e) = self
                .client
                .post(&endpoint)
                .json(&payload)
                .send()
                .await
                .and_then(|r| r.error_for_status())
            {
                errors.push(format!("Bark: {}", e));
            }
        }

        let sc_key = cfg.serverchan_key.trim();
        if !sc_key.is_empty() {
            channels.push("Server酱".to_string());
            let endpoint = format_serverchan_endpoint(sc_key);
            if let Err(e) = self
                .client
                .post(&endpoint)
                .form(&[("title", format!("RustDNS · {}", title)), ("desp", body.clone())])
                .send()
                .await
                .and_then(|r| r.error_for_status())
            {
                errors.push(format!("Server酱: {}", e));
            }
        }

        let delivered = !channels.is_empty() && errors.is_empty();
        let rec = AlertDispatchRecord {
            id: self.seq.fetch_add(1, Ordering::Relaxed),
            timestamp: Utc::now().to_rfc3339(),
            kind: kind.to_string(),
            title,
            body,
            channels,
            delivered,
            error: if errors.is_empty() {
                None
            } else {
                Some(errors.join("; "))
            },
        };
        self.push_record(rec.clone());
        rec
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_cooldown_dedup_and_formats_push_endpoints() {
        let disp = AlertDispatcher::new();
        assert!(disp.try_acquire_cooldown("dga", "malware.exe", 60));
        // Duplicate within cooldown window suppressed
        assert!(!disp.try_acquire_cooldown("dga", "MALWARE.EXE", 60));
        // Different actor passes
        assert!(disp.try_acquire_cooldown("dga", "other.exe", 60));

        assert_eq!(
            format_bark_endpoint("https://api.day.app/abc123/"),
            "https://api.day.app/abc123"
        );
        assert_eq!(
            format_serverchan_endpoint("SCT123456"),
            "https://sctapi.ftqq.com/SCT123456.send"
        );
    }
}
