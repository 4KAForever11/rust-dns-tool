//! Rust-owned Safe Apply State Machine with Crash-Recovery Journal & Zero-Downtime Proxy Standby.
//!
//! Solves all frontend-only Safe Apply reliability hazards:
//! 1. Countdown and automatic rollback timer run strictly in Rust (`tokio::spawn`), never relying
//!    on the WebView staying responsive or open.
//! 2. Writes `safe_apply_pending.json` before switching; if the app crashes or is killed mid-switch,
//!    the next startup automatically rolls back the exact bound adapter snapshot.
//! 3. If the Local DNS Proxy (`127.0.0.1:53`) was running on the target adapter, it stays alive in
//!    standby during verification and is ONLY detached after the user confirms keeping the new DNS.
//!    If verification fails, times out, or is rolled back, the adapter returns to `127.0.0.1` with
//!    the running proxy completely intact!

use chrono::Utc;
use rustdns_core::benchmark;
use rustdns_core::models::{OperationOutcome, SafeApplyStateEvent};
use rustdns_core::presets::AppStore;
use rustdns_proxy::LocalProxyManager;
use rustdns_win::dns_switch;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter};
use tokio::sync::watch;

pub const SAFE_APPLY_COUNTDOWN_SECS: u32 = 15;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingSafeApplyJournal {
    pub session_id: String,
    pub adapter_name: String,
    pub label: String,
    pub snapshot_id: String,
    pub was_local_proxy_running: bool,
    pub created_at: String,
    #[serde(default)]
    pub previous_proxy: Option<crate::models::LocalProxyConfig>,
    #[serde(default)]
    pub hot_swap: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SafeApplyDecision {
    Pending,
    Keep,
    Rollback(String),
}

struct ActiveSession {
    journal: PendingSafeApplyJournal,
    decision_tx: watch::Sender<SafeApplyDecision>,
    latest_state: SafeApplyStateEvent,
}

pub struct SafeApplyManager {
    proxy: Arc<LocalProxyManager>,
    store: AppStore,
    active: Mutex<Option<ActiveSession>>,
}

impl SafeApplyManager {
    pub fn new(store: AppStore, proxy: Arc<LocalProxyManager>) -> Self {
        Self {
            proxy,
            store,
            active: Mutex::new(None),
        }
    }

    fn journal_path(&self) -> PathBuf {
        self.store.base_dir.join("safe_apply_pending.json")
    }

    fn write_journal(&self, journal: &PendingSafeApplyJournal) -> Result<(), String> {
        fs::create_dir_all(&self.store.base_dir).map_err(|e| e.to_string())?;
        let tmp = self.journal_path().with_extension("tmp");
        fs::write(
            &tmp,
            serde_json::to_vec(journal).map_err(|e| e.to_string())?,
        )
        .and_then(|_| fs::rename(tmp, self.journal_path()))
        .map_err(|e| e.to_string())
    }

    fn restore(&self, j: &PendingSafeApplyJournal) -> Result<OperationOutcome, String> {
        if let Some(old) = &j.previous_proxy {
            self.proxy.update_config(old.clone())?;
            if j.hot_swap {
                self.remove_journal();
                return Ok(OperationOutcome {
                    ok: true,
                    message: "已恢复原上游".into(),
                    detail: None,
                    snapshot_id: None,
                });
            }
        }
        let out = dns_switch::execute_snapshot_rollback(
            &self.store,
            &j.snapshot_id,
            Some(&j.adapter_name),
            true,
        )?;
        if out.ok {
            if j.previous_proxy.is_some() {
                self.proxy.detach_session_for_direct_switch(&j.adapter_name);
            }
            self.remove_journal();
        }
        Ok(out)
    }

    pub fn pending(&self) -> bool {
        self.current_state().is_some() || self.journal_path().exists()
    }
    fn remove_journal(&self) {
        let _ = fs::remove_file(self.journal_path());
    }

    fn read_journal(&self) -> Option<PendingSafeApplyJournal> {
        fs::read_to_string(self.journal_path())
            .ok()
            .and_then(|s| serde_json::from_str::<PendingSafeApplyJournal>(&s).ok())
    }

    pub fn current_state(&self) -> Option<SafeApplyStateEvent> {
        self.active
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|a| a.latest_state.clone()))
    }

    /// Invoked on app startup: if a previous Safe Apply session was interrupted by a crash,
    /// force-kill, or power loss, automatically rolls back that exact bound snapshot!
    pub fn recover_pending_on_startup(&self) -> Option<OperationOutcome> {
        let journal = self.read_journal()?;
        self.restore(&journal).ok()
    }

    pub fn rollback_unconfirmed_on_exit(&self) {
        let taken = self.active.lock().ok().and_then(|mut g| g.take());
        if let Some(active) = taken {
            let _ = active
                .decision_tx
                .send(SafeApplyDecision::Rollback("退出".into()));
            let _ = self.restore(&active.journal);
        }
    }

    /// User clicked "Keep" — cancels rollback timer, clears crash-recovery journal, and ONLY NOW
    /// releases any standby local proxy session that was kept alive during verification.
    pub fn confirm_keep(
        &self,
        session_id: Option<&str>,
        local_proxy: &LocalProxyManager,
    ) -> Result<OperationOutcome, String> {
        let taken = {
            let mut guard = self.active.lock().map_err(|_| "Safe Apply 状态锁异常")?;
            let matches = match (guard.as_ref(), session_id) {
                (Some(s), Some(id)) => s.journal.session_id == id,
                (Some(_), None) => true,
                (None, _) => false,
            };
            if matches
                && guard
                    .as_ref()
                    .is_some_and(|a| a.latest_state.phase != "confirming")
            {
                return Err("请等待连通性校验完成".into());
            }
            if matches {
                guard.take()
            } else {
                None
            }
        };

        let Some(sess) = taken else {
            return Ok(OperationOutcome {
                ok: true,
                message: "当前没有待确认的切换会话".to_string(),
                detail: None,
                snapshot_id: None,
            });
        };

        let _ = sess.decision_tx.send(SafeApplyDecision::Keep);
        self.remove_journal();

        // Now that the new DNS is verified and confirmed, cleanly release the standby local proxy!
        if sess.journal.was_local_proxy_running {
            let _ = local_proxy.detach_session_for_direct_switch(&sess.journal.adapter_name);
        }

        Ok(OperationOutcome {
            ok: true,
            message: format!("已确认保留「{}」DNS 配置", sess.journal.label),
            detail: None,
            snapshot_id: Some(sess.journal.snapshot_id),
        })
    }

    /// User clicked "Rollback Now" (or backend requests rollback).
    pub fn trigger_rollback(
        &self,
        session_id: Option<&str>,
        reason: &str,
    ) -> Result<OperationOutcome, String> {
        let taken = {
            let mut guard = self.active.lock().map_err(|_| "Safe Apply 状态锁异常")?;
            let matches = match (guard.as_ref(), session_id) {
                (Some(s), Some(id)) => s.journal.session_id == id,
                (Some(_), None) => true,
                (None, _) => false,
            };
            if matches {
                guard.take()
            } else {
                None
            }
        };

        let Some(sess) = taken else {
            return Ok(OperationOutcome {
                ok: false,
                message: "当前没有可回滚的安全切换会话".to_string(),
                detail: None,
                snapshot_id: None,
            });
        };

        let _ = sess
            .decision_tx
            .send(SafeApplyDecision::Rollback(reason.to_string()));
        let mut out = self.restore(&sess.journal)?;
        if out.ok {
            out.message = if sess.journal.was_local_proxy_running {
                format!("{}，原本地 53 端口代理已无缝保持运行", reason)
            } else {
                reason.to_string()
            };
        }
        Ok(out)
    }

    /// Starts a backend-driven Safe Apply transaction:
    /// 1. Writes crash-recovery journal.
    /// 2. Runs 3-tier graded connectivity verification (`verify_connectivity`).
    /// 3. If failed -> auto-rolls back immediately.
    /// 4. If passed -> runs authoritative 15s countdown in Rust; if unconfirmed at 0s -> auto-rolls back.
    #[allow(clippy::too_many_arguments)]
    pub fn start_session(
        self: &Arc<Self>,
        app: AppHandle,
        adapter_name: String,
        label: String,
        snapshot_id: String,
        target_ip: Option<String>,
        doh_url: Option<String>,
        was_local_proxy_running: bool,
        previous_proxy: Option<crate::models::LocalProxyConfig>,
        hot_swap: bool,
    ) -> Result<SafeApplyStateEvent, String> {
        let session_id = format!("sa-{}", Utc::now().timestamp_millis());
        let journal = PendingSafeApplyJournal {
            session_id: session_id.clone(),
            adapter_name: adapter_name.clone(),
            label: label.clone(),
            snapshot_id: snapshot_id.clone(),
            was_local_proxy_running,
            previous_proxy,
            hot_swap,
            created_at: Utc::now().to_rfc3339(),
        };
        if let Err(e) = self.write_journal(&journal) {
            let out = self.restore(&journal)?;
            return Err(format!("无法保存恢复记录 · {e} · {}", out.message));
        }

        let initial = SafeApplyStateEvent {
            session_id: session_id.clone(),
            phase: "probing".to_string(),
            adapter_name: adapter_name.clone(),
            label: label.clone(),
            snapshot_id: snapshot_id.clone(),
            seconds_left: SAFE_APPLY_COUNTDOWN_SECS,
            total_seconds: SAFE_APPLY_COUNTDOWN_SECS,
            probe_result: None,
            message: Some(format!("正在执行三级连通性校验（{}）…", label)),
            was_local_proxy_running,
        };

        let (decision_tx, mut decision_rx) = watch::channel(SafeApplyDecision::Pending);
        if let Ok(mut guard) = self.active.lock() {
            *guard = Some(ActiveSession {
                journal: journal.clone(),
                decision_tx,
                latest_state: initial.clone(),
            });
        }
        let _ = app.emit("safe-apply-state", &initial);

        let mgr = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            // Brief settle pause so Windows Dnscache finishes reloading before Tier 2 OS check
            tokio::time::sleep(std::time::Duration::from_millis(220)).await;

            if *decision_rx.borrow() != SafeApplyDecision::Pending {
                return;
            }

            let probe = benchmark::verify_connectivity(target_ip, doh_url, Vec::new()).await;

            if *decision_rx.borrow() != SafeApplyDecision::Pending {
                return;
            }

            if !probe.ok {
                let fail_msg = format!(
                    "新 DNS「{}」三级连通性校验失败（{}），已自动回滚至切换前配置",
                    label, probe.summary
                );
                let rolling = SafeApplyStateEvent {
                    session_id: session_id.clone(),
                    phase: "rolling_back".to_string(),
                    adapter_name: adapter_name.clone(),
                    label: label.clone(),
                    snapshot_id: snapshot_id.clone(),
                    seconds_left: 0,
                    total_seconds: SAFE_APPLY_COUNTDOWN_SECS,
                    probe_result: Some(probe.clone()),
                    message: Some(fail_msg.clone()),
                    was_local_proxy_running,
                };
                let _ = app.emit("safe-apply-state", &rolling);

                let mgr_rb = Arc::clone(&mgr);
                let sid_rb = session_id.clone();
                let msg_rb = fail_msg.clone();
                let rb_res = tokio::task::spawn_blocking(move || {
                    mgr_rb.trigger_rollback(Some(&sid_rb), &msg_rb)
                })
                .await
                .ok()
                .and_then(|r| r.ok());

                let final_msg = rb_res
                    .map(|o| o.message)
                    .unwrap_or_else(|| "回滚未完成，请检查网卡与恢复记录".into());
                let done = SafeApplyStateEvent {
                    session_id: session_id.clone(),
                    phase: "rolled_back".to_string(),
                    adapter_name: adapter_name.clone(),
                    label: label.clone(),
                    snapshot_id: snapshot_id.clone(),
                    seconds_left: 0,
                    total_seconds: SAFE_APPLY_COUNTDOWN_SECS,
                    probe_result: Some(probe),
                    message: Some(final_msg.clone()),
                    was_local_proxy_running,
                };
                let _ = app.emit("safe-apply-state", &done);
                crate::refresh_tray_menu_async(app.clone());
                let _ = app.emit(
                    "adapter-updated",
                    serde_json::json!({ "ok": false, "message": final_msg }),
                );
                return;
            }

            // Tiered probe passed -> enter authoritative Rust 15s confirmation countdown
            for left in (1..=SAFE_APPLY_COUNTDOWN_SECS).rev() {
                let evt = SafeApplyStateEvent {
                    session_id: session_id.clone(),
                    phase: "confirming".to_string(),
                    adapter_name: adapter_name.clone(),
                    label: label.clone(),
                    snapshot_id: snapshot_id.clone(),
                    seconds_left: left,
                    total_seconds: SAFE_APPLY_COUNTDOWN_SECS,
                    probe_result: Some(probe.clone()),
                    message: Some(probe.summary.clone()),
                    was_local_proxy_running,
                };
                if let Ok(mut guard) = mgr.active.lock() {
                    if let Some(a) = guard.as_mut() {
                        if a.journal.session_id == session_id {
                            a.latest_state = evt.clone();
                        }
                    }
                }
                let _ = app.emit("safe-apply-state", &evt);
                if let Some(tray) = app.tray_by_id(crate::TRAY_ID) {
                    let _ = tray.set_tooltip(Some(format!("{} · {} 秒后回滚", label, left)));
                }

                tokio::select! {
                    _ = decision_rx.changed() => {
                        if *decision_rx.borrow() != SafeApplyDecision::Pending {
                            return;
                        }
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
                }
            }

            // Countdown reached 0 without user confirmation -> auto-rollback in Rust!
            if *decision_rx.borrow() != SafeApplyDecision::Pending {
                return;
            }
            let timeout_msg = format!(
                "{} 秒未确认保留「{}」，已自动回滚至切换前配置",
                SAFE_APPLY_COUNTDOWN_SECS, label
            );
            let rolling = SafeApplyStateEvent {
                session_id: session_id.clone(),
                phase: "rolling_back".to_string(),
                adapter_name: adapter_name.clone(),
                label: label.clone(),
                snapshot_id: snapshot_id.clone(),
                seconds_left: 0,
                total_seconds: SAFE_APPLY_COUNTDOWN_SECS,
                probe_result: Some(probe.clone()),
                message: Some(timeout_msg.clone()),
                was_local_proxy_running,
            };
            let _ = app.emit("safe-apply-state", &rolling);

            let mgr_rb = Arc::clone(&mgr);
            let sid_rb = session_id.clone();
            let msg_rb = timeout_msg.clone();
            let rb_res = tokio::task::spawn_blocking(move || {
                mgr_rb.trigger_rollback(Some(&sid_rb), &msg_rb)
            })
            .await
            .ok()
            .and_then(|r| r.ok());

            let final_msg = rb_res
                .map(|o| o.message)
                .unwrap_or_else(|| "回滚未完成，请检查网卡与恢复记录".into());
            let done = SafeApplyStateEvent {
                session_id,
                phase: "rolled_back".to_string(),
                adapter_name,
                label,
                snapshot_id,
                seconds_left: 0,
                total_seconds: SAFE_APPLY_COUNTDOWN_SECS,
                probe_result: Some(probe),
                message: Some(final_msg.clone()),
                was_local_proxy_running,
            };
            let _ = app.emit("safe-apply-state", &done);
            crate::refresh_tray_menu_async(app.clone());
            let _ = app.emit(
                "adapter-updated",
                serde_json::json!({ "ok": true, "message": final_msg }),
            );
        });

        Ok(initial)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hot_swap_recovery_preserves_previous_upstream() {
        let dir = std::env::temp_dir().join(format!("rustdns-safe-{}", std::process::id()));
        let store = AppStore::new(dir.clone());
        let proxy = Arc::new(LocalProxyManager::new(store.clone()));
        let manager = SafeApplyManager::new(store.clone(), proxy);
        let mut old = rustdns_proxy::load_proxy_config(&store);
        old.primary_preset_id = "original".into();
        manager
            .write_journal(&PendingSafeApplyJournal {
                session_id: "test".into(),
                snapshot_id: String::new(),
                adapter_name: "test".into(),
                label: "test".into(),
                hot_swap: true,
                previous_proxy: Some(old),
                created_at: String::new(),
                was_local_proxy_running: false,
            })
            .unwrap();
        assert!(manager.pending());
        assert!(manager.recover_pending_on_startup().unwrap().ok);
        assert!(!manager.pending());
        assert_eq!(
            rustdns_proxy::load_proxy_config(&store).primary_preset_id,
            "original"
        );
        let _ = fs::remove_dir_all(dir);
    }
}
