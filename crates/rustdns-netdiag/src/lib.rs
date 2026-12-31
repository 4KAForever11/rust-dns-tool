//! Driverless Windows network diagnostics crate (`rustdns-netdiag`).
//!
//! Strictly decoupled from `rustdns-proxy`, `rustdns-wfp`, and Tauri so every
//! diagnostic module can be mounted on-demand with zero cold-start overhead.

pub mod arp_guard;
pub mod bufferbloat;
pub mod focus_mode;
pub mod mtr;
