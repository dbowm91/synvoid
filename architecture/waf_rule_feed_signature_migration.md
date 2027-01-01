# WAF rule-feed signature migration qualification

The deployed rule-feed path remains Ed25519. `RuleFeedManager::fetch_rules`
delegates to the existing response decode and signature verification sequence:
deserialize the existing `RuleFeedResponse`, parse the timestamp, serialize the
same fields with an empty signature, verify with the configured Ed25519 public
key, then project into `ParsedRules`. The golden fixture pins that serialization
and the actual decoder accepts the original signature while rejecting altered
content, an untrusted key, missing signature, and a PQ-sized signature. No
production configuration, trust root, signature algorithm, or fallback changes.

The separate qualification-only verifier rehearses a detached envelope over
exactly those canonical payload bytes using the unpublished shared
`eggnet-sign` crate, pinned only in the disposable CI checkout at
`2e126d265e925126f35dbd4187ea263acf4814ee`. It is not a new dependency or a shipping feed
format. The envelope is exactly four ASCII bytes `SVRF`, one version byte
(1), one profile byte (1 = ML-DSA-65, 2 = ML-DSA-87), and the exact raw
signature (3309 or 4627 bytes respectively). Extra bytes, unknown versions and
wrong profile are rejected before verification. The raw public key must be
configured separately as an exact pin (1952 or 2592 bytes respectively); it
does not come from the feed. The local verifier must explicitly choose one
policy; there is no implicit algorithm negotiation or fallback. Shared
signature framing uses domain `synvoid/waf-rule-feed`, context version 1,
and the exact canonical payload, bounded by the provider's 1 MiB cap.
The legacy Ed25519 signature remains unframed and is not equivalent to the
shared crate's framed Ed25519 migration policy.

This is a local native test rehearsal, not end-to-end activation. The current
`load_from_disk` restores `ParsedRules` from local `rules.json` without
retaining or re-verifying the original signed envelope. Before selecting a
strict production policy, retain the authenticated wire object and ensure
startup, offline restoration, pending/apply and refresh all enforce the
configured profile and pin. Decide separately how to migrate existing local
snapshots and handle an unavailable signed cache without accepting an
unsigned or classical substitute under strict policy. Preserve existing
generation, downgrade, persistence and worker acknowledgement semantics;
review publication/rotation and resource limits independently. This local
cache design constraint is not a claim of remote exploitability.

ML-DSA-87 provides the category-5 signature algorithm used in CNSA 2.0;
ML-DSA-65 is a separate explicit category-3 interoperability policy. The
fixture is not CNSA compliance, validated module status, key-custody or
operational qualification. No public feed traffic or production keys.
