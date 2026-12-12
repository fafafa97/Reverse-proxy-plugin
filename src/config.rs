//! Validated plugin configuration parsed from the SDK handshake.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default user-facing message returned when an unregistered foreign multi-turn session is blocked.
pub const DEFAULT_FOREIGN_SESSION_MESSAGE: &str = "此会话为陌生会话,为避免openai风控,烦请新建对话后 指出当前对话的深度链接或者会话id,桌面端用户可以右键当前会话然后选择复制深度链接,也可以在新窗口中描述当前任务,ai能够自己寻找聊天,了解当前会话内容";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Auto,
    PoolRotation,
    CarpoolSingle,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactPolicy {
    #[default]
    Reject,
    AllowSameOwner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct Settings {
    mode: Mode,
    trust_client_key_isolation: bool,
    compact_policy: CompactPolicy,
    session_ttl_seconds: u64,
    max_sessions_per_bucket: usize,
    preserve_reasoning_plaintext_summary: bool,
    credential_cache_ttl_ms: u64,
    reject_foreign_sessions: bool,
    foreign_session_message: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mode: Mode::Auto,
            trust_client_key_isolation: true,
            compact_policy: CompactPolicy::Reject,
            session_ttl_seconds: 604_800,
            max_sessions_per_bucket: 32,
            preserve_reasoning_plaintext_summary: true,
            credential_cache_ttl_ms: 5_000,
            reject_foreign_sessions: true,
            foreign_session_message: DEFAULT_FOREIGN_SESSION_MESSAGE.to_owned(),
        }
    }
}

/// Validated runtime configuration for an instance of `cpr.session-isolator`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct PluginConfig(Settings);

impl PluginConfig {
    /// Parse and validate configuration JSON against `plugin.json` bounds.
    ///
    /// # Errors
    ///
    /// Returns an error message when types, unknown keys, or numeric bounds are invalid.
    pub fn parse(value: &Value) -> Result<Self, &'static str> {
        if !value.is_object() {
            return Err("expected configuration object");
        }
        let settings = Settings::deserialize(value).map_err(|_| "invalid configuration")?;
        if !(300..=2_592_000).contains(&settings.session_ttl_seconds)
            || !(4..=64).contains(&settings.max_sessions_per_bucket)
            || settings.credential_cache_ttl_ms > 60_000
            || settings.foreign_session_message.trim().is_empty()
            || settings.foreign_session_message.chars().count() > 1_024
        {
            return Err("configuration outside supported range");
        }
        Ok(Self(settings))
    }

    #[must_use]
    pub const fn mode(&self) -> Mode {
        self.0.mode
    }

    #[must_use]
    pub const fn trust_client_key_isolation(&self) -> bool {
        self.0.trust_client_key_isolation
    }

    #[must_use]
    pub const fn compact_policy(&self) -> CompactPolicy {
        self.0.compact_policy
    }

    #[must_use]
    pub const fn ttl_ms(&self) -> u64 {
        self.0.session_ttl_seconds * 1_000
    }

    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.0.max_sessions_per_bucket
    }

    #[must_use]
    pub const fn preserve_reasoning_plaintext_summary(&self) -> bool {
        self.0.preserve_reasoning_plaintext_summary
    }

    #[must_use]
    pub const fn credential_cache_ttl_ms(&self) -> u64 {
        self.0.credential_cache_ttl_ms
    }

    #[must_use]
    pub const fn reject_foreign_sessions(&self) -> bool {
        self.0.reject_foreign_sessions
    }

    #[must_use]
    pub fn foreign_session_message(&self) -> &str {
        &self.0.foreign_session_message
    }
}
