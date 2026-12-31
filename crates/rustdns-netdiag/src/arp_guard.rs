//! Native Win32 ARP & Gateway MAC Jump Detector (`rustdns-netdiag::arp_guard`).
//!
//! Uses Win32 `SendARP` directly to probe the active gateway's link-layer MAC
//! without spawning PowerShell or re-enumerating all adapters every poll cycle.

use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ArpChangeEvent {
    pub timestamp: String,
    pub adapter_guid: String,
    pub ssid: String,
    pub gateway_ip: String,
    pub previous_mac: String,
    pub current_mac: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArpProbeResult {
    pub adapter_guid: String,
    pub ssid: String,
    pub gateway_ip: String,
    pub current_mac: Option<String>,
    pub baseline_mac: Option<String>,
    pub changed: bool,
    pub alert_message: Option<String>,
    pub history: Vec<ArpChangeEvent>,
}

/// Formats raw 6-byte MAC address as uppercase hyphen-separated string (`AA-BB-CC-DD-EE-FF`).
pub fn format_mac(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 6 || bytes[..6].iter().all(|b| *b == 0) {
        return None;
    }
    Some(format!(
        "{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

/// Directly probes the gateway's MAC address using Win32 `SendARP` (zero PowerShell, zero driver).
#[cfg(windows)]
pub fn probe_gateway_mac_sendarp(
    gateway_ip: Ipv4Addr,
    src_ip: Option<Ipv4Addr>,
) -> Result<Option<String>, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;

    let dest = u32::from_ne_bytes(gateway_ip.octets());
    let src = src_ip
        .map(|ip| u32::from_ne_bytes(ip.octets()))
        .unwrap_or(0);
    let mut mac = [0u8; 8];
    let mut len: u32 = 6;
    let code = unsafe { SendARP(dest, src, mac.as_mut_ptr().cast(), &mut len) };
    if code == 0 {
        Ok(format_mac(&mac[..(len as usize).min(6)]))
    } else {
        // Non-zero means ARP unreachable / neighbor unavailable on current L2 segment
        Ok(None)
    }
}

#[cfg(not(windows))]
pub fn probe_gateway_mac_sendarp(
    _gateway_ip: Ipv4Addr,
    _src_ip: Option<Ipv4Addr>,
) -> Result<Option<String>, String> {
    Ok(None)
}

/// In-memory ARP baseline tracker keyed by `(adapter_guid, ssid, gateway_ip)`.
#[derive(Debug, Default)]
pub struct ArpBaselineTracker {
    baselines: HashMap<String, String>,
    history: Vec<ArpChangeEvent>,
}

impl ArpBaselineTracker {
    fn key(adapter_guid: &str, ssid: &str, gateway_ip: &str) -> String {
        format!(
            "{}|{}|{}",
            adapter_guid.trim().to_ascii_lowercase(),
            ssid.trim(),
            gateway_ip.trim()
        )
    }

    /// Evaluates a newly observed MAC against the trusted baseline.
    /// Does NOT silently overwrite the baseline on jump — the user must explicitly trust
    /// the new MAC (or reset) so repeated polls keep surfacing an unacknowledged spoof!
    pub fn evaluate(
        &mut self,
        adapter_guid: &str,
        ssid: &str,
        gateway_ip: &str,
        observed_mac: Option<String>,
    ) -> ArpProbeResult {
        let key = Self::key(adapter_guid, ssid, gateway_ip);
        let Some(curr_raw) = observed_mac.filter(|s| !s.trim().is_empty()) else {
            return ArpProbeResult {
                adapter_guid: adapter_guid.to_string(),
                ssid: ssid.to_string(),
                gateway_ip: gateway_ip.to_string(),
                current_mac: None,
                baseline_mac: self.baselines.get(&key).cloned(),
                changed: false,
                alert_message: None,
                history: self.history.clone(),
            };
        };

        let curr = curr_raw.trim().to_ascii_uppercase();
        if let Some(prev) = self.baselines.get(&key).cloned() {
            if prev != curr {
                let already_logged = self.history.first().is_some_and(|e| {
                    e.adapter_guid == adapter_guid
                        && e.gateway_ip == gateway_ip
                        && e.previous_mac == prev
                        && e.current_mac == curr
                });
                if !already_logged {
                    self.history.insert(
                        0,
                        ArpChangeEvent {
                            timestamp: Utc::now().to_rfc3339(),
                            adapter_guid: adapter_guid.to_string(),
                            ssid: ssid.to_string(),
                            gateway_ip: gateway_ip.to_string(),
                            previous_mac: prev.clone(),
                            current_mac: curr.clone(),
                        },
                    );
                    self.history.truncate(20);
                }
                let msg = format!(
                    "网关 {gateway_ip} MAC 发生跳变：{prev} → {curr}，请核实是否更换路由器或遭遇 ARP 欺骗"
                );
                return ArpProbeResult {
                    adapter_guid: adapter_guid.to_string(),
                    ssid: ssid.to_string(),
                    gateway_ip: gateway_ip.to_string(),
                    current_mac: Some(curr),
                    baseline_mac: Some(prev),
                    changed: true,
                    alert_message: Some(msg),
                    history: self.history.clone(),
                };
            }
        } else {
            self.baselines.insert(key.clone(), curr.clone());
        }

        ArpProbeResult {
            adapter_guid: adapter_guid.to_string(),
            ssid: ssid.to_string(),
            gateway_ip: gateway_ip.to_string(),
            current_mac: Some(curr.clone()),
            baseline_mac: Some(curr),
            changed: false,
            alert_message: None,
            history: self.history.clone(),
        }
    }

    /// Explicitly pins a newly observed gateway MAC as the trusted baseline (e.g. after router swap).
    pub fn trust_mac(&mut self, adapter_guid: &str, ssid: &str, gateway_ip: &str, mac: &str) {
        let key = Self::key(adapter_guid, ssid, gateway_ip);
        let clean = mac.trim().to_ascii_uppercase();
        if !clean.is_empty() {
            self.baselines.insert(key, clean);
        }
    }

    /// Clears all in-memory baselines and history (e.g. when monitoring is reset).
    pub fn clear(&mut self) {
        self.baselines.clear();
        self.history.clear();
    }

    pub fn history(&self) -> Vec<ArpChangeEvent> {
        self.history.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_gateway_mac_jump_and_allows_explicit_trust() {
        let mut tracker = ArpBaselineTracker::default();
        let r1 = tracker.evaluate(
            "{NIC-1}",
            "Office-WiFi",
            "192.168.1.1",
            Some("aa-bb-cc-dd-ee-01".into()),
        );
        assert!(!r1.changed);
        assert_eq!(r1.baseline_mac.as_deref(), Some("AA-BB-CC-DD-EE-01"));

        // Steady poll does not alert
        let r2 = tracker.evaluate(
            "{NIC-1}",
            "Office-WiFi",
            "192.168.1.1",
            Some("AA-BB-CC-DD-EE-01".into()),
        );
        assert!(!r2.changed);
        assert!(r2.history.is_empty());

        // Simulated ARP spoof / gateway MAC jump triggers persistent alert & event log
        let r3 = tracker.evaluate(
            "{NIC-1}",
            "Office-WiFi",
            "192.168.1.1",
            Some("66-77-88-99-AA-BB".into()),
        );
        assert!(r3.changed);
        assert!(r3.alert_message.is_some());
        assert_eq!(r3.history.len(), 1);
        assert_eq!(r3.history[0].previous_mac, "AA-BB-CC-DD-EE-01");
        assert_eq!(r3.history[0].current_mac, "66-77-88-99-AA-BB");

        // Second poll with same spoofed MAC does not spam duplicate history entries
        let r4 = tracker.evaluate(
            "{NIC-1}",
            "Office-WiFi",
            "192.168.1.1",
            Some("66-77-88-99-AA-BB".into()),
        );
        assert!(r4.changed);
        assert_eq!(r4.history.len(), 1);

        // User explicitly trusts the new router MAC -> alert clears cleanly
        tracker.trust_mac("{NIC-1}", "Office-WiFi", "192.168.1.1", "66-77-88-99-AA-BB");
        let r5 = tracker.evaluate(
            "{NIC-1}",
            "Office-WiFi",
            "192.168.1.1",
            Some("66-77-88-99-AA-BB".into()),
        );
        assert!(!r5.changed);
        assert_eq!(r5.baseline_mac.as_deref(), Some("66-77-88-99-AA-BB"));
    }

    #[test]
    fn format_mac_rejects_zeros_and_short_slices() {
        assert_eq!(format_mac(&[0, 0, 0, 0, 0, 0]), None);
        assert_eq!(format_mac(&[1, 2, 3]), None);
        assert_eq!(
            format_mac(&[0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]).as_deref(),
            Some("00-1A-2B-3C-4D-5E")
        );
    }
}
