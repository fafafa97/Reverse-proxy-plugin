//! Two-phase 256-bucket CAS session ledger, owner revision fingerprinting, and TTL maintenance.

use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use gateway_plugin_sdk::{
    ErrorCode, PluginFault, SendState,
    call::{
        host::{
            AUTH_GET_RUNTIME, AuthGetRequest, AuthRuntimeAccount, STATE_GET, STATE_PUT,
            StateGetRequest, StateGetResult, StatePutRequest, StatePutResult,
        },
        middleware::MiddlewareHeader,
        observation::{RequestCompleted, RequestOutcome},
    },
    client::{Empty, HostClient, TypedCall, TypedReply},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::config::PluginConfig;

pub const NAMESPACE: &str = "session_ledger";
const MAX_BYTES: usize = 30_720;
const STALE_MS: u64 = 600_000;
const MAX_OWNER_CACHE_ENTRIES: usize = 1_024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    pub account_id: String,
    pub credential_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Flight {
    pub request_id: String,
    pub attempt_index: u32,
    pub target_owner: Owner,
    pub candidate_epoch: u64,
    pub candidate_uuid: String,
    pub started_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub incarnation_nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_owner: Option<Owner>,
    pub epoch: u64,
    pub upstream_session_uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_flight: Option<Flight>,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bucket {
    pub sessions: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptOutcome {
    Proceed {
        upstream_uuid: String,
        epoch: u64,
        cutover: bool,
        tracked: Option<(String, String)>,
    },
    Reject {
        reason: &'static str,
    },
}

struct CachedOwner {
    fingerprint: String,
    expires_at_ms: u64,
}

fn invalid_state() -> PluginFault {
    PluginFault::new(ErrorCode::InvalidInput, "invalid state contract")
}

pub(crate) fn now_unix_ms() -> Result<u64, PluginFault> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid_state())?
        .as_millis()
        .try_into()
        .map_err(|_| invalid_state())
}

/// Extract the logical client conversation identifier from ingress headers or body.
#[must_use]
pub fn extract_raw_session_key(
    headers: &[MiddlewareHeader],
    body: Option<&Value>,
) -> Option<String> {
    for candidate in ["session-id", "session_id", "thread-id", "x-codex-thread-id"] {
        if let Some(header) = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(candidate))
            && let Ok(text) = std::str::from_utf8(&header.value)
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() && trimmed.len() <= 256 {
                return Some(trimmed.to_owned());
            }
        }
    }
    if let Some(obj) = body.and_then(Value::as_object) {
        let target = if obj.get("type").and_then(Value::as_str) == Some("response.create")
            && let Some(nested) = obj.get("response").and_then(Value::as_object)
        {
            nested
        } else {
            obj
        };
        if let Some(cache_key) = target.get("prompt_cache_key").and_then(Value::as_str) {
            let trimmed = cache_key.trim();
            if !trimmed.is_empty() && trimmed.len() <= 256 {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Derive `(bucket_key, session_hash)` isolated by `(client_key_id, raw_session_key)`.
#[must_use]
pub fn derive_session_key(client_key_id: &str, raw_session_key: &str) -> (String, String) {
    let mut hasher = Sha256::new();
    hasher.update(b"cpr.session-isolator/session/v1\0");
    hasher.update(client_key_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(raw_session_key.as_bytes());
    let digest = hasher.finalize();
    let bucket = format!("b{:02x}", digest[0]);
    let session_hash = hex::encode(digest);
    (bucket, session_hash)
}

pub(crate) fn prune(
    bucket: &mut Bucket,
    now: u64,
    config: &PluginConfig,
) -> Result<bool, PluginFault> {
    let before = bucket.sessions.len();
    let mut changed = false;
    bucket.sessions.retain(|_, entry| {
        if let Some(flight) = &entry.in_flight {
            if now.saturating_sub(flight.started_at_ms) > STALE_MS {
                entry.epoch = entry.epoch.max(flight.candidate_epoch);
                entry.in_flight = None;
                entry.active_owner = None;
                entry.updated_at_ms = now;
                changed = true;
            }
            true
        } else {
            now.saturating_sub(entry.updated_at_ms) <= config.ttl_ms()
        }
    });
    loop {
        if bucket.sessions.len() <= config.max_entries()
            && serde_json::to_vec(&bucket)
                .map_err(|_| invalid_state())?
                .len()
                <= MAX_BYTES
        {
            break;
        }
        let key = bucket
            .sessions
            .iter()
            .filter(|(_, entry)| entry.in_flight.is_none())
            .min_by_key(|(_, entry)| entry.updated_at_ms)
            .map(|(key, _)| key.clone())
            .ok_or_else(|| {
                PluginFault::new(ErrorCode::Capacity, "bucket holds live reservations")
            })?;
        bucket.sessions.remove(&key);
    }
    Ok(changed || bucket.sessions.len() != before)
}

async fn state_rpc<P: Serialize, R: DeserializeOwned>(
    host: &HostClient,
    method: &str,
    params: P,
) -> Result<R, PluginFault> {
    let reply = host
        .call(
            method,
            serde_json::to_value(params).map_err(|_| invalid_state())?,
            Vec::new(),
        )
        .await
        .map_err(|e| e.into_plugin_fault())?;
    if !reply.payload.is_empty() {
        return Err(invalid_state());
    }
    serde_json::from_value(reply.result).map_err(|_| invalid_state())
}

async fn read_bucket(
    host: &HostClient,
    bucket_key: &str,
) -> Result<(Bucket, Option<u64>, bool), PluginFault> {
    let get: StateGetResult = state_rpc(
        host,
        STATE_GET,
        StateGetRequest {
            namespace: NAMESPACE.to_owned(),
            key: bucket_key.to_owned(),
        },
    )
    .await?;
    let Some(record) = get.record else {
        return Ok((Bucket::default(), None, false));
    };
    if record.schema_version != 1 {
        return Err(invalid_state());
    }
    let oversized = serde_json::to_vec(&record.value)
        .map_err(|_| invalid_state())?
        .len()
        > MAX_BYTES;
    let bucket: Bucket = serde_json::from_value(record.value).map_err(|_| invalid_state())?;
    Ok((bucket, Some(record.version), oversized))
}

async fn write_bucket(
    host: &HostClient,
    bucket_key: &str,
    bucket: &Bucket,
    expected_version: Option<u64>,
) -> Result<u64, PluginFault> {
    let put = StatePutRequest {
        namespace: NAMESPACE.to_owned(),
        key: bucket_key.to_owned(),
        value: serde_json::to_value(bucket).map_err(|_| invalid_state())?,
        expected_version,
    };
    let result: StatePutResult = state_rpc(host, STATE_PUT, put).await?;
    Ok(result.version)
}

fn fingerprint_runtime_account(rt: &AuthRuntimeAccount) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"cpr.session-isolator/owner/v1\0");
    hasher.update(rt.credential_revision.to_be_bytes());
    hasher.update(b"\0");
    hasher.update(rt.authentication_kind.as_bytes());
    hasher.update(b"\0");
    if let Some(acct) = &rt.upstream_account_id {
        hasher.update(acct.as_bytes());
    }
    hasher.update(b"\0");
    if let Some(user) = &rt.upstream_user_id {
        hasher.update(user.as_bytes());
    }
    format!("fp:{}", &hex::encode(hasher.finalize())[..24])
}

/// Manages the 256-bucket session ledger, non-secret owner revision cache, and periodic GC.
#[derive(Default)]
pub struct SessionLedger {
    next_bucket: AtomicU8,
    owner_cache: Mutex<HashMap<String, CachedOwner>>,
}

impl SessionLedger {
    /// Resolve non-secret `(account_id, credential_fingerprint)` for the selected account.
    pub async fn resolve_owner(
        &self,
        host: &HostClient,
        account_id: &str,
        context_revision: Option<u64>,
        config: &PluginConfig,
        now_ms: u64,
    ) -> Owner {
        if let Some(rev) = context_revision {
            return Owner {
                account_id: account_id.to_owned(),
                credential_fingerprint: format!("rev:{rev}"),
            };
        }

        let ttl = config.credential_cache_ttl_ms();
        if ttl > 0
            && let Ok(cache) = self.owner_cache.lock()
            && let Some(hit) = cache.get(account_id)
            && now_ms < hit.expires_at_ms
        {
            return Owner {
                account_id: account_id.to_owned(),
                credential_fingerprint: hit.fingerprint.clone(),
            };
        }

        let fingerprint = match Self::query_runtime_fingerprint(host, account_id).await {
            Some(fp) => fp,
            None => {
                let mut h = Sha256::new();
                h.update(b"cpr.session-isolator/fallback-owner/v1\0");
                h.update(account_id.as_bytes());
                format!("acct:{}", &hex::encode(h.finalize())[..16])
            }
        };

        if ttl > 0
            && let Ok(mut cache) = self.owner_cache.lock()
        {
            if cache.len() >= MAX_OWNER_CACHE_ENTRIES {
                cache.retain(|_, v| now_ms < v.expires_at_ms);
                if cache.len() >= MAX_OWNER_CACHE_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(
                account_id.to_owned(),
                CachedOwner {
                    fingerprint: fingerprint.clone(),
                    expires_at_ms: now_ms.saturating_add(ttl),
                },
            );
        }

        Owner {
            account_id: account_id.to_owned(),
            credential_fingerprint: fingerprint,
        }
    }

    async fn query_runtime_fingerprint(host: &HostClient, account_id: &str) -> Option<String> {
        let payload = serde_json::to_vec(&AuthGetRequest {
            account_id: account_id.to_owned(),
        })
        .ok()?;
        let reply = host
            .call(AUTH_GET_RUNTIME, serde_json::json!({}), payload)
            .await
            .ok()?;
        if reply.result != serde_json::json!({}) {
            return None;
        }
        let runtime: AuthRuntimeAccount = serde_json::from_slice(&reply.payload).ok()?;
        Some(fingerprint_runtime_account(&runtime))
    }

    /// Execute Phase-1 CAS reservation before forwarding an attempt to upstream.
    ///
    /// # Errors
    ///
    /// Returns [`PluginFault`] if private state contract validation fails or CAS conflicts exceed 8 retries.
    #[allow(clippy::too_many_arguments)]
    pub async fn prepare_attempt(
        &self,
        host: &HostClient,
        config: &PluginConfig,
        request_id: &str,
        attempt_index: u32,
        client_key_id: &str,
        raw_session_key: Option<&str>,
        portability: Result<(), &'static str>,
        target_owner: Owner,
        now_ms: u64,
    ) -> Result<AttemptOutcome, PluginFault> {
        if !config.trust_client_key_isolation() || raw_session_key.is_none() {
            return match portability {
                Err(reason) => Ok(AttemptOutcome::Reject { reason }),
                Ok(()) => Ok(AttemptOutcome::Proceed {
                    upstream_uuid: Uuid::now_v7().to_string(),
                    epoch: 1,
                    cutover: true,
                    tracked: None,
                }),
            };
        }

        let raw_key = raw_session_key.unwrap_or_default();
        let (bucket_key, session_key) = derive_session_key(client_key_id, raw_key);

        for attempt in 0..8 {
            let (mut bucket, version, _) = read_bucket(host, &bucket_key).await?;
            let _ = prune(&mut bucket, now_ms, config)?;

            let existing = bucket.sessions.get(&session_key).cloned();
            let (new_entry, cutover, epoch, upstream_uuid) = match existing {
                None => {
                    if let Err(reason) = portability {
                        return Ok(AttemptOutcome::Reject { reason });
                    }
                    let uuid = Uuid::now_v7().to_string();
                    let entry = Entry {
                        incarnation_nonce: Uuid::new_v4().simple().to_string(),
                        active_owner: None,
                        epoch: 1,
                        upstream_session_uuid: uuid.clone(),
                        in_flight: Some(Flight {
                            request_id: request_id.to_owned(),
                            attempt_index,
                            target_owner: target_owner.clone(),
                            candidate_epoch: 1,
                            candidate_uuid: uuid.clone(),
                            started_at_ms: now_ms,
                        }),
                        updated_at_ms: now_ms,
                    };
                    (entry, true, 1, uuid)
                }
                Some(entry) => {
                    let conflict_in_flight = entry
                        .in_flight
                        .as_ref()
                        .is_some_and(|f| f.target_owner != target_owner);
                    let same_owner =
                        entry.active_owner.as_ref() == Some(&target_owner) && !conflict_in_flight;
                    if same_owner {
                        let uuid = entry.upstream_session_uuid.clone();
                        let ep = entry.epoch;
                        let updated = Entry {
                            incarnation_nonce: entry.incarnation_nonce,
                            active_owner: entry.active_owner,
                            epoch: ep,
                            upstream_session_uuid: uuid.clone(),
                            in_flight: Some(Flight {
                                request_id: request_id.to_owned(),
                                attempt_index,
                                target_owner: target_owner.clone(),
                                candidate_epoch: ep,
                                candidate_uuid: uuid.clone(),
                                started_at_ms: now_ms,
                            }),
                            updated_at_ms: now_ms,
                        };
                        (updated, false, ep, uuid)
                    } else {
                        if let Err(reason) = portability {
                            return Ok(AttemptOutcome::Reject { reason });
                        }
                        let base_epoch = entry
                            .epoch
                            .max(entry.in_flight.as_ref().map_or(0, |f| f.candidate_epoch));
                        let next_epoch = base_epoch.saturating_add(1).max(1);
                        let uuid = Uuid::now_v7().to_string();
                        let updated = Entry {
                            incarnation_nonce: entry.incarnation_nonce,
                            active_owner: None,
                            epoch: entry.epoch,
                            upstream_session_uuid: entry.upstream_session_uuid,
                            in_flight: Some(Flight {
                                request_id: request_id.to_owned(),
                                attempt_index,
                                target_owner: target_owner.clone(),
                                candidate_epoch: next_epoch,
                                candidate_uuid: uuid.clone(),
                                started_at_ms: now_ms,
                            }),
                            updated_at_ms: now_ms,
                        };
                        (updated, true, next_epoch, uuid)
                    }
                }
            };

            bucket.sessions.insert(session_key.clone(), new_entry);
            let _ = prune(&mut bucket, now_ms, config)?;

            match write_bucket(host, &bucket_key, &bucket, version).await {
                Ok(_) => {
                    return Ok(AttemptOutcome::Proceed {
                        upstream_uuid,
                        epoch,
                        cutover,
                        tracked: Some((bucket_key, session_key)),
                    });
                }
                Err(e) if e.code == ErrorCode::Conflict && attempt < 7 => {
                    tokio::time::sleep(Duration::from_millis(1 << attempt)).await;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("final CAS conflict returned in loop")
    }

    /// Clear `in_flight` when an attempt fails before any bytes were sent (`SendState::NotSent`).
    pub async fn rollback_not_sent(
        &self,
        host: &HostClient,
        bucket_key: &str,
        session_key: &str,
        request_id: &str,
        attempt_index: u32,
        now_ms: u64,
    ) {
        for attempt in 0..4 {
            let Ok((mut bucket, Some(version), _)) = read_bucket(host, bucket_key).await else {
                return;
            };
            let Some(entry) = bucket.sessions.get_mut(session_key) else {
                return;
            };
            let matches = entry
                .in_flight
                .as_ref()
                .is_some_and(|f| f.request_id == request_id && f.attempt_index == attempt_index);
            if !matches {
                return;
            }
            entry.in_flight = None;
            entry.updated_at_ms = now_ms;
            match write_bucket(host, bucket_key, &bucket, Some(version)).await {
                Ok(_) => return,
                Err(e) if e.code == ErrorCode::Conflict && attempt < 3 => {
                    tokio::time::sleep(Duration::from_millis(1 << attempt)).await;
                }
                Err(_) => return,
            }
        }
    }

    /// Phase-2 CAS commit or taint on `RequestCompleted` observation.
    ///
    /// # Errors
    ///
    /// Returns [`PluginFault`] if bucket state fails contract validation or CAS exhausts retries.
    pub async fn complete_request(
        &self,
        host: &HostClient,
        config: &PluginConfig,
        bucket_key: &str,
        session_key: &str,
        done: &RequestCompleted,
    ) -> Result<(), PluginFault> {
        let now_ms = now_unix_ms()?.max(done.completed_at_ms);
        for attempt in 0..8 {
            let (mut bucket, Some(version), _) = read_bucket(host, bucket_key).await? else {
                return Ok(());
            };
            let Some(entry) = bucket.sessions.get_mut(session_key) else {
                return Ok(());
            };
            let Some(flight) = entry.in_flight.clone() else {
                return Ok(());
            };
            if flight.request_id != done.request_id {
                return Ok(());
            }
            let effective_ts = entry.updated_at_ms.max(now_ms);

            if done.terminal.outcome == RequestOutcome::Succeeded
                && done
                    .account_id
                    .as_deref()
                    .is_none_or(|actual| actual == flight.target_owner.account_id)
            {
                entry.active_owner = Some(flight.target_owner);
                entry.epoch = flight.candidate_epoch;
                entry.upstream_session_uuid = flight.candidate_uuid;
                entry.in_flight = None;
                entry.updated_at_ms = effective_ts;
            } else if done.terminal.send_state == SendState::NotSent {
                entry.in_flight = None;
                entry.updated_at_ms = effective_ts;
            } else {
                entry.epoch = entry.epoch.max(flight.candidate_epoch);
                entry.active_owner = None;
                entry.in_flight = None;
                entry.updated_at_ms = effective_ts;
            }

            let _ = prune(&mut bucket, now_ms, config)?;
            match write_bucket(host, bucket_key, &bucket, Some(version)).await {
                Ok(_) => return Ok(()),
                Err(e) if e.code == ErrorCode::Conflict && attempt < 7 => {
                    tokio::time::sleep(Duration::from_millis(1 << attempt)).await;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("final CAS conflict returned in loop")
    }

    /// Periodic maintenance scan over 32 of the 256 buckets per `plugin.reconcile` call.
    ///
    /// # Errors
    ///
    /// Returns [`PluginFault`] if any bucket violates schema/version invariants or exhausts CAS retries.
    pub async fn reconcile(
        &self,
        call: TypedCall<Empty>,
        config: &PluginConfig,
    ) -> Result<TypedReply<Empty>, PluginFault> {
        let now = now_unix_ms()?;
        let start = self.next_bucket.fetch_add(32, Ordering::Relaxed);
        for offset in 0..32 {
            let key = format!("b{:02x}", start.wrapping_add(offset));
            Self::clean_single_bucket(&call.host, &key, now, config).await?;
        }
        Ok(TypedReply::new(Empty {}))
    }

    async fn clean_single_bucket(
        host: &HostClient,
        key: &str,
        now: u64,
        config: &PluginConfig,
    ) -> Result<(), PluginFault> {
        for attempt in 0..8 {
            let (mut bucket, Some(version), oversized) = read_bucket(host, key).await? else {
                return Ok(());
            };
            if !prune(&mut bucket, now, config)? && !oversized {
                return Ok(());
            }
            match write_bucket(host, key, &bucket, Some(version)).await {
                Ok(_) => return Ok(()),
                Err(e) if e.code == ErrorCode::Conflict && attempt < 7 => {
                    tokio::time::sleep(Duration::from_millis(1 << attempt)).await;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("final CAS conflict returned in loop")
    }
}

/// Backwards-compatible wrapper exposing maintenance-only execution.
#[derive(Default)]
pub struct Maintenance {
    ledger: SessionLedger,
}

impl Maintenance {
    /// Run a 32-bucket maintenance sweep.
    ///
    /// # Errors
    ///
    /// Propagates [`SessionLedger::reconcile`] errors.
    pub async fn run(
        &self,
        call: TypedCall<Empty>,
        config: &PluginConfig,
    ) -> Result<TypedReply<Empty>, PluginFault> {
        self.ledger.reconcile(call, config).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const NOW: u64 = 1_000_000;

    fn owner() -> Owner {
        Owner {
            account_id: "fixture".into(),
            credential_fingerprint: "fixture-revision".into(),
        }
    }

    fn entry(updated: u64, started: Option<u64>) -> Entry {
        Entry {
            incarnation_nonce: "fixture".into(),
            active_owner: Some(owner()),
            epoch: 2,
            upstream_session_uuid: "00000000-0000-7000-8000-000000000002".into(),
            in_flight: started.map(|started_at_ms| Flight {
                request_id: "request".into(),
                attempt_index: 1,
                target_owner: owner(),
                candidate_epoch: 3,
                candidate_uuid: "00000000-0000-7000-8000-000000000003".into(),
                started_at_ms,
            }),
            updated_at_ms: updated,
        }
    }

    fn cfg(cap: usize) -> PluginConfig {
        PluginConfig::parse(&json!({"maxSessionsPerBucket":cap,"sessionTtlSeconds":300})).unwrap()
    }

    #[test]
    fn ttl_boundary_preserves_active_fences_and_invalidates_stale_owner() {
        let mut bucket = Bucket {
            sessions: BTreeMap::from([
                ("live".into(), entry(0, Some(NOW - STALE_MS))),
                ("stale".into(), entry(0, Some(NOW - STALE_MS - 1))),
                ("expired".into(), entry(NOW - 300_001, None)),
                ("exact".into(), entry(NOW - 300_000, None)),
                ("future".into(), entry(NOW + 1, None)),
            ]),
        };
        let config = cfg(8);
        assert!(prune(&mut bucket, NOW, &config).unwrap());
        assert!(!bucket.sessions.contains_key("expired"));
        assert!(bucket.sessions.contains_key("exact"));
        assert!(bucket.sessions.contains_key("future"));
        assert!(bucket.sessions["live"].in_flight.is_some());
        let stale = &bucket.sessions["stale"];
        assert!(stale.in_flight.is_none() && stale.active_owner.is_none());
        assert_eq!((stale.epoch, stale.updated_at_ms), (3, NOW));
        assert!(!prune(&mut bucket, NOW, &config).unwrap());
    }

    #[test]
    fn count_pressure_evicts_oldest_idle_only() {
        let mut bucket = Bucket {
            sessions: (0..6)
                .map(|i| (format!("s{i}"), entry(NOW + i, (i == 0).then_some(NOW))))
                .collect(),
        };
        assert!(prune(&mut bucket, NOW, &cfg(4)).unwrap());
        assert_eq!(bucket.sessions.len(), 4);
        assert!(bucket.sessions.contains_key("s0"));
        assert!(!bucket.sessions.contains_key("s1"));
        assert!(!bucket.sessions.contains_key("s2"));
    }

    #[test]
    fn capacity_does_not_clear_live_reservations() {
        let mut bucket = Bucket {
            sessions: (0..5)
                .map(|i| (format!("s{i}"), entry(NOW, Some(NOW))))
                .collect(),
        };
        assert_eq!(
            prune(&mut bucket, NOW, &cfg(4)).unwrap_err().code,
            ErrorCode::Capacity
        );
        assert_eq!(bucket.sessions.len(), 5);
    }

    #[test]
    fn byte_pressure_uses_serialized_size_not_character_count() {
        let mut bucket = Bucket {
            sessions: (0..48)
                .map(|i| {
                    let mut e = entry(NOW + i, None);
                    e.active_owner.as_mut().unwrap().account_id = "猫".repeat(128);
                    (format!("{i:064x}"), e)
                })
                .collect(),
        };
        assert!(serde_json::to_vec(&bucket).unwrap().len() > MAX_BYTES);
        assert!(prune(&mut bucket, NOW, &cfg(64)).unwrap());
        assert!(serde_json::to_vec(&bucket).unwrap().len() <= MAX_BYTES);
        assert!(!bucket.sessions.contains_key(&format!("{:064x}", 0)));
    }
}
