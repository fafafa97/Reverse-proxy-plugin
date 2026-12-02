//! `cpr.session-isolator` — Dual-topology cross-account session isolation plugin for `codex-proxy-rs`.

pub mod config;
pub mod guards;
pub mod history;
pub mod ledger;
pub mod plugin;

pub use ledger as maintenance;
pub use plugin::SessionIsolator;

/// Embedded author manifest (`plugin.json`) shared by runtime registration and `cpr-plugin package`.
pub const AUTHOR_MANIFEST: &[u8] = include_bytes!("../plugin.json");
