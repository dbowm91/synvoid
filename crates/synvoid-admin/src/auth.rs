//! Admin API token authentication.
//!
//! Provides bcrypt-based admin token hashing/verification and
//! brute-force rate limiting for the admin API.

use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
pub const MAX_AUTH_ATTEMPTS: usize = 5;
pub const AUTH_LOCKOUT_DURATION: Duration = Duration::from_secs(300);
const AUTH_WINDOW_DURATION: Duration = Duration::from_secs(60);
const BCRYPT_COST: u32 = 12;

pub struct AuthRateLimiter {
    attempts: Arc<RwLock<HashMap<String, AuthAttemptState>>>,
}

struct AuthAttemptState {
    times: Vec<Instant>,
    locked_at: Option<Instant>,
}

pub fn hash_admin_token_with_cost(token: &str, cost: u32) -> Result<String, String> {
    bcrypt::hash(token, cost).map_err(|e| format!("bcrypt hashing failed: {}", e))
}

pub fn hash_admin_token(token: &str) -> Result<String, String> {
    hash_admin_token_with_cost(token, BCRYPT_COST)
}

pub fn verify_admin_token(token: &str, hash: &str) -> bool {
    bcrypt::verify(token, hash).unwrap_or(false)
}

/// Dummy hash for constant-work verification when no bearer token is present.
/// Same cost family as production hashes; never logs secrets.
pub const DUMMY_ADMIN_HASH: &str = "$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/LewY5GyYzS.xJ5mW6";
const ADMIN_CRYPTO_CONCURRENCY: usize = 4;
const ADMIN_CRYPTO_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);
const ADMIN_MIN_DELAY: Duration = Duration::from_millis(200);

static ADMIN_TOKEN_SEMAPHORE: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(ADMIN_CRYPTO_CONCURRENCY)));

async fn acquire_admin_permit() -> Option<tokio::sync::OwnedSemaphorePermit> {
    let sem = Arc::clone(&ADMIN_TOKEN_SEMAPHORE);
    match tokio::time::timeout(ADMIN_CRYPTO_ACQUIRE_TIMEOUT, async move {
        sem.acquire_owned().await
    })
    .await
    {
        Ok(Ok(permit)) => Some(permit),
        _ => None,
    }
}

/// Least-privilege class for a configured bearer secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BearerTokenRole {
    Admin,
    ReadOnly,
}

/// One bcrypt hash plus entitlement for a configured admin bearer token.
#[derive(Debug, Clone)]
pub struct AdminBearerSlot {
    pub hash: String,
    pub role: BearerTokenRole,
    /// Config map key (`primary` for `[admin].token`) for audit attribution.
    pub name: String,
}

/// Typed admin-token verification outcome.
///
/// `Busy` must stay distinguishable from `Invalid`: overload is a server
/// condition (503, do not count as a failed login), not a credential failure
/// (401, count). The Basic-Auth sibling
/// (`synvoid_auth::BasicAuthResult::BackendBusy`) exists for exactly this
/// reason and maps to 503.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminTokenResult {
    Valid {
        role: BearerTokenRole,
        token_name: String,
    },
    Invalid,
    /// The bounded crypto pool was saturated; nobody was authenticated.
    Busy,
}

impl AdminTokenResult {
    pub fn is_valid(&self) -> bool {
        matches!(self, Self::Valid { .. })
    }

    pub fn is_busy(&self) -> bool {
        matches!(self, Self::Busy)
    }
}

/// Bounded admin-token verification (Phase 43 D). Never runs bcrypt on a
/// Tokio core thread; overload fails closed (`Busy`, authenticates nobody).
/// Exactly one bcrypt per call — callers must not add a second dummy verify
/// after a failed real verify.
///
/// The minimum-delay padding is applied on every path, including `Busy`, so
/// overload is not distinguishable from a credential check by latency.
/// Verify a bearer token against any configured bcrypt hash. Every hash is
/// checked so a match position does not leak via early exit.
pub async fn verify_admin_token_against_hashes_async(
    token: &str,
    hashes: &[String],
) -> AdminTokenResult {
    if hashes.is_empty() {
        return AdminTokenResult::Invalid;
    }
    let slots: Vec<AdminBearerSlot> = hashes
        .iter()
        .map(|hash| AdminBearerSlot {
            hash: hash.clone(),
            role: BearerTokenRole::Admin,
            name: String::new(),
        })
        .collect();
    verify_admin_token_against_slots_async(token, &slots).await
}

/// Verify a bearer token against configured slots. Every hash is checked so
/// match position does not leak via early exit.
pub async fn verify_admin_token_against_slots_async(
    token: &str,
    slots: &[AdminBearerSlot],
) -> AdminTokenResult {
    if slots.is_empty() {
        return AdminTokenResult::Invalid;
    }
    let start = std::time::Instant::now();
    let outcome = match acquire_admin_permit().await {
        Some(_permit) => {
            let token = token.to_string();
            let slots = slots.to_vec();
            let matched = tokio::task::spawn_blocking(move || {
                let mut role: Option<BearerTokenRole> = None;
                let mut name: Option<String> = None;
                for slot in &slots {
                    if bcrypt::verify(&token, &slot.hash).unwrap_or(false) {
                        role = Some(slot.role);
                        name = Some(slot.name.clone());
                    }
                }
                role.zip(name)
            })
            .await
            .ok()
            .flatten();
            matched.map_or(AdminTokenResult::Invalid, |(role, token_name)| {
                AdminTokenResult::Valid { role, token_name }
            })
        }
        None => AdminTokenResult::Busy,
    };
    if start.elapsed() < ADMIN_MIN_DELAY {
        tokio::time::sleep(ADMIN_MIN_DELAY - start.elapsed()).await;
    }
    outcome
}

pub async fn verify_admin_token_async(token: &str, hash: &str) -> AdminTokenResult {
    let start = std::time::Instant::now();
    let outcome = match acquire_admin_permit().await {
        Some(_permit) => {
            let token = token.to_string();
            let hash = hash.to_string();
            let valid = tokio::task::spawn_blocking(move || {
                bcrypt::verify(token, hash.as_str()).unwrap_or(false)
            })
            .await
            .unwrap_or(false);
            if valid {
                AdminTokenResult::Valid {
                    role: BearerTokenRole::Admin,
                    token_name: String::new(),
                }
            } else {
                AdminTokenResult::Invalid
            }
        }
        None => AdminTokenResult::Busy,
    };
    if start.elapsed() < ADMIN_MIN_DELAY {
        tokio::time::sleep(ADMIN_MIN_DELAY - start.elapsed()).await;
    }
    outcome
}

/// Constant-work dummy verification for missing/unparsable tokens.
/// One bounded bcrypt plus minimum-delay padding; no second verify.
pub async fn verify_dummy_admin_token_async() {
    let start = std::time::Instant::now();
    if let Some(_permit) = acquire_admin_permit().await {
        let _ = tokio::task::spawn_blocking(|| {
            bcrypt::verify("dummy_password_for_timing", DUMMY_ADMIN_HASH).unwrap_or(false)
        })
        .await;
        drop(_permit);
    }
    if start.elapsed() < ADMIN_MIN_DELAY {
        tokio::time::sleep(ADMIN_MIN_DELAY - start.elapsed()).await;
    }
}

impl AuthRateLimiter {
    pub fn new() -> Self {
        Self {
            attempts: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn record_failure(&self, identifier: &str) {
        let mut attempts = self.attempts.write();
        // Inline cleanup that previously required a separate write lock (TOCTOU).
        if let Some(state) = attempts.get_mut(identifier) {
            state.times.retain(|t| t.elapsed() < AUTH_WINDOW_DURATION);
            if state.times.is_empty() && state.locked_at.is_none() {
                attempts.remove(identifier);
            }
        }
        if attempts
            .get(identifier)
            .map(|e| {
                e.times
                    .iter()
                    .filter(|t| t.elapsed() < AUTH_WINDOW_DURATION)
                    .count()
            })
            .unwrap_or(0)
            >= MAX_AUTH_ATTEMPTS
        {
            return;
        }
        let entry = attempts
            .entry(identifier.to_string())
            .or_insert_with(|| AuthAttemptState {
                times: Vec::new(),
                locked_at: None,
            });
        entry.times.push(Instant::now());

        let recent: Vec<_> = entry
            .times
            .iter()
            .filter(|t| t.elapsed() < AUTH_WINDOW_DURATION)
            .cloned()
            .collect();
        entry.times = recent;

        if entry.times.len() >= MAX_AUTH_ATTEMPTS && entry.locked_at.is_none() {
            entry.locked_at = Some(Instant::now());
            let attempts = Arc::clone(&self.attempts);
            let id = identifier.to_string();
            tokio::spawn(async move {
                tokio::time::sleep(AUTH_LOCKOUT_DURATION).await;
                let mut attempts = attempts.write();
                attempts.remove(&id);
            });
        }
    }

    pub fn record_success(&self, identifier: &str) {
        let mut attempts = self.attempts.write();
        attempts.remove(identifier);
    }

    pub fn is_locked(&self, identifier: &str) -> bool {
        let attempts = self.attempts.read();
        attempts
            .get(identifier)
            .and_then(|state| state.locked_at)
            .is_some()
    }

    pub fn retry_after(&self, identifier: &str) -> Option<Duration> {
        let attempts = self.attempts.read();
        if let Some(state) = attempts.get(identifier) {
            if let Some(locked_at) = state.locked_at {
                let elapsed = locked_at.elapsed();
                if elapsed >= AUTH_LOCKOUT_DURATION {
                    return Some(Duration::ZERO);
                }
                return Some(AUTH_LOCKOUT_DURATION.saturating_sub(elapsed));
            }
        }
        None
    }

    pub fn cleanup_expired(&self) {
        let mut attempts = self.attempts.write();
        let now = Instant::now();
        attempts.retain(|_, state| {
            if state.locked_at.is_some() {
                return true;
            }
            state
                .times
                .retain(|t| now.duration_since(*t) < AUTH_WINDOW_DURATION);
            !state.times.is_empty()
        });
    }

    #[allow(dead_code)]
    fn cleanup_if_needed(&self, identifier: &str) {
        let mut attempts = self.attempts.write();
        if let Some(state) = attempts.get_mut(identifier) {
            state.times.retain(|t| t.elapsed() < AUTH_WINDOW_DURATION);
            if state.times.is_empty() && state.locked_at.is_none() {
                attempts.remove(identifier);
            }
        }
    }
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

pub static AUTH_RATE_LIMITER: std::sync::LazyLock<AuthRateLimiter> =
    std::sync::LazyLock::new(AuthRateLimiter::new);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_admin_token() {
        let token = "test_admin_token";
        let hash = hash_admin_token(token).unwrap();

        assert!(!hash.is_empty());
        assert_ne!(hash, token);
        assert!(hash.starts_with("$2"));
    }

    #[test]
    fn test_verify_admin_token_valid() {
        let token = "my_secret_token";
        let hash = hash_admin_token(token).unwrap();

        assert!(verify_admin_token(token, &hash));
    }

    #[test]
    fn test_verify_admin_token_invalid() {
        let token = "my_secret_token";
        let hash = hash_admin_token(token).unwrap();

        assert!(!verify_admin_token("wrong_token", &hash));
    }

    #[test]
    fn test_verify_admin_token_invalid_hash() {
        assert!(!verify_admin_token("token", "invalid_hash"));
    }

    #[test]
    fn test_auth_rate_limiter_record_failure() {
        let limiter = AuthRateLimiter::new();
        let identifier = "192.168.1.100";

        limiter.record_failure(identifier);

        let attempts = limiter.attempts.read();
        assert!(attempts.contains_key(identifier));
    }

    #[test]
    fn test_auth_rate_limiter_record_failure_multiple() {
        let limiter = AuthRateLimiter::new();
        let identifier = "192.168.1.101";

        for _ in 0..3 {
            limiter.record_failure(identifier);
        }

        let attempts = limiter.attempts.read();
        let entry = attempts.get(identifier);
        assert!(entry.is_some());
        assert!(entry.unwrap().times.len() <= MAX_AUTH_ATTEMPTS);
    }

    #[test]
    fn test_auth_rate_limiter_record_success() {
        let limiter = AuthRateLimiter::new();
        let identifier = "192.168.1.102";

        limiter.record_failure(identifier);
        limiter.record_failure(identifier);

        limiter.record_success(identifier);

        let attempts = limiter.attempts.read();
        assert!(!attempts.contains_key(identifier));
    }

    #[test]
    fn test_auth_rate_limiter_cleanup_expired() {
        let limiter = AuthRateLimiter::new();
        let identifier = "192.168.1.103";

        limiter.record_failure(identifier);
        limiter.cleanup_expired();

        let attempts = limiter.attempts.read();
        assert!(attempts.contains_key(identifier));
    }

    #[test]
    fn test_hash_admin_token_with_cost() {
        let token = "test_token";
        let hash_low = hash_admin_token_with_cost(token, 4).unwrap();
        let hash_high = hash_admin_token_with_cost(token, 12).unwrap();

        assert!(!hash_low.is_empty());
        assert!(!hash_high.is_empty());
    }

    #[test]
    fn test_auth_rate_limiter_separate_identifiers() {
        let limiter = AuthRateLimiter::new();

        limiter.record_failure("192.168.1.1");
        limiter.record_failure("192.168.1.2");

        let attempts = limiter.attempts.read();
        assert_eq!(attempts.len(), 2);
    }

    #[tokio::test]
    async fn test_auth_rate_limiter_is_locked() {
        let limiter = AuthRateLimiter::new();
        let identifier = "192.168.1.104";

        for _ in 0..MAX_AUTH_ATTEMPTS {
            limiter.record_failure(identifier);
        }

        assert!(limiter.is_locked(identifier));
    }

    #[tokio::test]
    async fn test_auth_rate_limiter_is_locked_not_expired() {
        let limiter = AuthRateLimiter::new();
        let identifier = "192.168.1.105";

        for _ in 0..MAX_AUTH_ATTEMPTS {
            limiter.record_failure(identifier);
        }

        assert!(limiter.is_locked(identifier));

        let retry = limiter.retry_after(identifier);
        assert!(retry.is_some());
    }

    #[test]
    fn test_auth_rate_limiter_retry_after_none_when_not_locked() {
        let limiter = AuthRateLimiter::new();
        let identifier = "192.168.1.106";

        assert!(limiter.retry_after(identifier).is_none());
    }

    #[test]
    fn test_auth_rate_limiter_retry_after_uses_lock_time() {
        let limiter = AuthRateLimiter::new();
        let identifier = "192.168.1.108";
        let locked_at = Instant::now() - Duration::from_secs(10);

        limiter.attempts.write().insert(
            identifier.to_string(),
            AuthAttemptState {
                times: vec![Instant::now()],
                locked_at: Some(locked_at),
            },
        );

        let retry = limiter.retry_after(identifier).expect("locked identifier");
        let lower = AUTH_LOCKOUT_DURATION.saturating_sub(Duration::from_secs(11));
        let upper = AUTH_LOCKOUT_DURATION.saturating_sub(Duration::from_secs(9));
        assert!(
            retry >= lower && retry <= upper,
            "retry-after should be anchored to lock time: {retry:?}"
        );
    }

    #[test]
    fn test_auth_rate_limiter_is_locked_false_before_threshold() {
        let limiter = AuthRateLimiter::new();
        let identifier = "192.168.1.107";

        for _ in 0..(MAX_AUTH_ATTEMPTS - 1) {
            limiter.record_failure(identifier);
        }

        assert!(!limiter.is_locked(identifier));
    }
}

#[cfg(test)]
mod multi_hash_tests {
    use super::{
        hash_admin_token, verify_admin_token_against_hashes_async,
        verify_admin_token_against_slots_async, AdminBearerSlot, AdminTokenResult,
        BearerTokenRole,
    };

    #[tokio::test]
    async fn accepts_any_configured_hash() {
        let primary = "primary_admin_token_at_least_32_chars!";
        let named = "named_ci_token_also_at_least_32_chars!!";
        let hashes = vec![
            hash_admin_token(primary).unwrap(),
            hash_admin_token(named).unwrap(),
        ];
        let result = verify_admin_token_against_hashes_async(named, &hashes).await;
        assert!(matches!(
            result,
            AdminTokenResult::Valid {
                role: BearerTokenRole::Admin,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn slots_carry_read_only_role() {
        let plain = "read_only_token_at_least_32_chars!!";
        let hash = hash_admin_token(plain).unwrap();
        let slots = vec![AdminBearerSlot {
            hash,
            role: BearerTokenRole::ReadOnly,
            name: "ci".to_string(),
        }];
        let result = verify_admin_token_against_slots_async(plain, &slots).await;
        assert_eq!(
            result,
            AdminTokenResult::Valid {
                role: BearerTokenRole::ReadOnly,
                token_name: "ci".to_string(),
            }
        );
    }
}

#[cfg(test)]
mod admin_token_result_tests {
    use super::{verify_admin_token_async, AdminTokenResult, BearerTokenRole, ADMIN_MIN_DELAY};
    use std::time::Instant;

    #[test]
    fn busy_is_distinguishable_from_invalid() {
        // Regression guard: overload previously collapsed into `false`, so a
        // saturated crypto pool answered 401 and was counted as a failed
        // login. `Busy` must stay a distinct outcome.
        assert_ne!(AdminTokenResult::Busy, AdminTokenResult::Invalid);
        assert!(AdminTokenResult::Busy.is_busy());
        assert!(!AdminTokenResult::Busy.is_valid());
        assert!(!AdminTokenResult::Invalid.is_busy());
        assert!(!AdminTokenResult::Invalid.is_valid());
        assert!(AdminTokenResult::Valid {
            role: BearerTokenRole::Admin,
            token_name: String::new(),
        }
        .is_valid());
    }

    #[tokio::test]
    async fn valid_token_authenticates() {
        let hash = super::hash_admin_token("correct-horse-battery-staple").unwrap();
        let start = Instant::now();
        let result = verify_admin_token_async("correct-horse-battery-staple", &hash).await;
        assert!(matches!(
            result,
            AdminTokenResult::Valid {
                role: BearerTokenRole::Admin,
                ..
            }
        ));
        assert!(
            start.elapsed() >= ADMIN_MIN_DELAY,
            "min-delay padding must apply on the success path too"
        );
    }

    #[tokio::test]
    async fn wrong_token_is_invalid_not_busy() {
        let hash = super::hash_admin_token("correct-horse-battery-staple").unwrap();
        let result = verify_admin_token_async("wrong-token", &hash).await;
        assert_eq!(result, AdminTokenResult::Invalid);
    }
}
