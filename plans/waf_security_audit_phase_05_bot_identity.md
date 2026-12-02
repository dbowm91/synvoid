# Security Audit Phase 05: Bot Identity and AI Crawler Coverage

Status: **IMPLEMENTED (2026-12-01)**, review corrective applied 2026-12-01.

**Review corrective (2026-12-01).** An independent review of this phase found
three defects and one documentation gap; all four are closed:

1. A PTR lookup that failed for a *local* reason (`EAI_OVERFLOW`, `EAI_MEMORY`,
   `EAI_SYSTEM`, ...) was classified as `NotFound` (a definite negative ->
   `Unverified` -> challenge) instead of `Failed` (`Unknown` -> allow).
   `classify_ptr_error` (`src/waf/assembly.rs`) now treats only
   `EAI_NONAME`/`EAI_NODATA` as a negative.
2. A cached PTR answer that failed forward confirmation was served from the
   *positive* cache (1 h) instead of the negative one (10 min).
   `CachedCrawlerVerifier::cache_hit` now drops the positive entry and re-files
   the address as a negative answer, so a crawler whose forward set rotates is
   challenged for minutes, not for the whole positive window.
3. The IPv6 arm of `is_public_address` (`src/waf/assembly.rs`) did not exclude
   `2001:db8::/32`, so a documentation address resolved `NotFound` (challenge)
   instead of `Unknown` (allow), inconsistently with the IPv4 arm. Added
   `is_documentation()`.
4. The phase's test list asked for a missing `User-Agent` to follow the
   empty-UA path (tarpit). That item is **deliberately not taken**: a client
   that wants to lie sends a UA, so tarpitting headerless requests buys no
   enforcement while changing a whole class of real clients (internal health
   probes, minimal HTTP libraries) from allowed to stalled — and it broke
   four unrelated regression tests that model exactly those clients. A
   missing UA stays `Allowed` (`bot.rs::classify`), an empty one still
   tarpits, and `docs/BOT_PROTECTION.md` states the distinction and the
   `exempt_paths` remedy.

**Corrective open (2026-12-01).** The post-implementation review found that
the permit is released when `lookup_timeout` fires while the `spawn_blocking`
resolve keeps running, so `concurrency` bounds awaiters rather than outstanding
DNS work; and that IPv4-mapped peers are never verified because
`is_public_address` and `ReverseRecord::confirms` compare exact addresses. Both
are scheduled in
`plans/waf_security_audit_corrective_phase_05_crawler_bounds.md`.

**Evidence (implemented 2026-12-01).** Design A is
`crates/synvoid-waf/src/crawler_verify.rs`: `CrawlerIdentity` (`:60`),
`CrawlerVerifier` (`:86`), `ReverseRecord::confirms` (`:211` — label-boundary
suffix plus forward-set containment), `CrawlerResolver` (`:239`),
`CrawlerVerificationSettings` (`:251`) and `CachedCrawlerVerifier` (`:473`),
with two moka caches (positive `crawler_cache_secs`, negative
`crawler_negative_cache_secs`), a bounded `tokio::sync::mpsc` queue, a
`Semaphore(8)`, single-flight per address, `spawn_blocking` behind a 2 s
`timeout`, and a `Weak`-holding consumer so a WAF reload drops the generation
instead of leaking the task. Design B is `UNVERIFIED_CRAWLER_REASON`
(`bot.rs:19`), `BotRequestContext` (`bot.rs:37`) and
`BotDetector::check_with_context` (`bot.rs:261`), which consults the verifier
only for a UA that matched `known_bots_allow`. Design C is
`CrawlerVerificationMode` (`defaults.rs:321`), the new `BotDefaults` keys
(`defaults.rs:356`-`367`), the eight added AI tokens and the `SiteBotConfig`
additions (`site/defensive.rs:13`-`30`) resolved site-over-global inside
`classify`. Design D is `is_exempt` (`bot.rs:481`) plus the suppression gate
in `WafCore::check_bot_protection` (`src/waf/mod.rs:1546`); exemptions reach
the Challenge and Tarpit arms only, so a confirmed AI crawler still receives
403 on an exempt path. Composition owns the resolver: `DnsCrawlerResolver`
(`src/waf/assembly.rs:293`), `reverse_name` (`:372`),
`assemble_crawler_verifier` and `assemble_detectors`.

Proving tests (all `crates/synvoid-waf` unless noted):
`spoofed_googlebot_from_an_unverified_ip_is_challenged`,
`unverified_crawler_is_blocked_when_the_mode_says_block`,
`verified_crawler_is_allowed_even_with_a_scraped_ua`,
`resolver_failure_keeps_todays_behaviour`,
`crawler_verification_allow_disables_the_check`,
`verification_without_an_address_cannot_contradict_the_ua`,
`crawler_cache_positive_and_negative_ttl`,
`queue_full_returns_unknown_without_blocking`,
`site_bot_override_replaces_the_ai_list_and_scraper_list`,
`isbot_detection_can_be_disabled_without_disabling_the_ai_list`,
`none_user_agent_follows_the_empty_ua_path_when_verification_is_enforced`,
`exempt_paths_and_methods_are_segment_scoped`, and
`exempt_path_does_not_bypass_ai_blocking` (`src/waf/mod.rs`).

Deviations. (1) `std::net::lookup_addr` is not stable in this toolchain and
`synvoid-dns` exposes no PTR client, so `src/waf/assembly.rs` makes the same
call through `libc::getnameinfo` with `NI_NAMEREQD` (the crate already
depends on `libc`, so no dependency was added); the forward confirmation uses
`ToSocketAddrs`. (2) A UA token with no published rDNS recipe
(`facebookexternalhit`, `twitterbot`, ...) resolves to `Unknown` — today's
allow — rather than `Unverified`: there is no suffix to confirm against, and
challenging link-preview fetchers would be a regression. (3) `EAI_AGAIN` and
`EAI_FAIL` map to `Failed` (unknown) and every other `getnameinfo` error to
`NotFound` (a definite negative); mapping every error to unknown would make
the check inert for a spoof from an address that publishes no PTR.
(4) No `BotDetectionResult` variant was added: `block` mode reuses
`Blocked { reason: "unverified_crawler", bot_type: "crawler_identity" }`, so
`synvoid_waf::enforcement::bot_candidate` and
`tests/track3_invariant_closure.rs` keep their exhaustive matches. (5)
`docs/BOT_PROTECTION.md` is outside this session's write scope; the three
modes, the TTLs, the replace-not-extend rule and the exemption semantics are
carried by the `defaults.rs` and `bot.rs` rustdoc until the docs pass lands.
Audit: findings **B1** (High), **B2**, **B3**, **B4** of
`plans/waf_security_multiservice_audit_followup_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_security_multiservice_audit_followup_roadmap.md`.
Predecessor: `plans/waf_security_audit_phase_01_challenge_verification.md` —
B1's only useful enforcement is "challenge the spoof", which requires a
challenge that can be passed. Do 01 first.
Depends on: 01 for the challenge outcome; decision **D-A6** is the plan's
default.

## The findings

**B1 — the allowlist is a free pass.**
`crates/synvoid-waf/src/bot.rs` classifies by substring:

- `known_bots_allow`, `ai_crawlers_block` and `scraper_patterns` are
  `ua_lower.contains(pattern)` scans over `HashSet<String>` (`bot.rs:266-282`);
- `isbot::Bots::is_bot` runs unconditionally (`bot.rs:230`) and maps to 403,
  with no configuration switch;
- `None` UA -> `Allowed(no_user_agent)` (`bot.rs:191-204`) while an empty UA
  -> `Tarpit` — inconsistent, and the missing-UA case fails open;
- there is no forward-confirmed reverse DNS anywhere in `src/` or
  `crates/synvoid-waf`.

Sending `User-Agent: Mozilla/5.0 (compatible; Googlebot/2.1)` reproduces the
allow path exactly, for any client, from any address.

**B2 — the AI list is a static default.**
`crates/synvoid-config/src/defaults.rs:378` ships GPTBot, OAI-SearchBot,
ChatGPT-User, ClaudeBot, Claude-Web, anthropic-ai, PerplexityBot,
Google-Extended, Applebot-Extended, Bytespider, CCBot, Amazonbot,
meta-externalagent, cohere-training-data-crawler and FacebookBot. Missing
verbatim: Perplexity-User, YouBot, Diffbot, ImagesiftBot, Timpibot,
Omgilibot, webzio, cohere-ai. The shipped list is replaced, not extended, when
an operator sets `ai_crawlers_block` — which is correct but undocumented.

**B3 — per-site control is one field.**
`SiteBotConfig` (`crates/synvoid-config/src/site/defensive.rs:1-15`) overrides
`inherit`, `block_ai_crawlers`, `enable_css_honeypot`, `enable_js_challenge`
and `challenge_type`. There is no `block_scrapers` key (the production
constructor forces it true, `src/waf/assembly.rs:228-236`), no per-site AI or
scraper list, and no path or method exemption. An API served from the same
site cannot opt out of tarpit or challenge.

**B4 — enforcement shape.**
AI -> immediate 403; scraper -> tarpit; `curl`/`postman`/`python-requests`/
`go-http-client` -> challenge (`src/waf/mod.rs:1382-1445`). There is no
HEAD/OPTIONS exemption, so a health check with one of those UAs receives an
HTML challenge. (The per-request cost of this decision is Phase 07's O10.)

## Design

### A. A verifier the sync bot stage can consult

`check_bot_protection` is synchronous, so it cannot perform DNS. Split the
concern:

    // crates/synvoid-waf/src/crawler_verify.rs
    pub enum CrawlerIdentity {
        Verified(&'static str),  // "googlebot", "bingbot", ...
        Unverified,
        Unknown,                 // no answer yet / resolver failure
    }

    pub trait CrawlerVerifier: Send + Sync {
        fn verify(&self, ip: IpAddr, ua: &str) -> CrawlerIdentity;
    }

`verify` is a cache read. Population happens off the request path:

- a bounded worker (semaphore 8) runs `tokio::task::spawn_blocking` with
  `std::net::lookup_addr(ip)` for PTR and `std::net::lookup_host(name)` for
  the forward confirmation;
- a positive result requires the forward address set to contain `ip` **and**
  the PTR name to end with one of the expected suffixes for that UA token
  (googlebot.com/google.com, search.msn.com, yandex.com,
  applebot.apple.com, duckduckgo.com, ...);
- cache: moka, 10k entries, positive TTL 1 h, negative 10 min, single-flight
  per IP; a full queue returns `Unknown` rather than blocking;
- timeout 2 s per lookup; on timeout the entry is cached as `Unknown` for
  10 min.

No new dependency: `std::net::lookup_addr` is stable and the blocking work is
isolated on the blocking pool. `synvoid-dns` is not used, because it owns the
authoritative server and exposes no simple PTR client.

### B. Enforcement

`BotDetector` gains `Option<Arc<dyn CrawlerVerifier>>` and consults it only
for a UA that matched `known_bots_allow`:

| Verifier result | Action |
|---|---|
| `Verified(name)` | allow (today's behaviour) |
| `Unverified` | configurable, default `challenge` |
| `Unknown` | allow (today's behaviour; no new blocking on DNS failure) |

Config (`[defaults.bot]`):

    crawler_verification = "challenge"   # allow | challenge | block
    crawler_cache_secs = 3600
    crawler_negative_cache_secs = 600

Default `challenge` changes behaviour only for a spoofed UA: a real crawler
resolves to `Verified`, and a DNS failure resolves to `Unknown` -> allow.
That is the property that keeps this from breaking the open web.

Enforcement is skipped entirely when `crawler_verification = "allow"`, which
is the documented rollback.

### C. AI list and per-site surface

1. Add the missing tokens to `default_ai_crawlers_block`: `perplexity-user`,
   `youbot`, `diffbot`, `imagesiftbot`, `timpibot`, `omgili`, `webzio`,
   `cohere-ai`. Keep `cohere-training-data-crawler`.
2. Document that `ai_crawlers_block` **replaces** the shipped list.
3. Extend `SiteBotConfig`:

       block_scrapers: Option<bool>
       ai_crawlers_block: Option<Vec<String>>
       scraper_patterns: Option<Vec<String>>
       exempt_paths: Option<Vec<String>>
       exempt_methods: Option<Vec<String>>

   `check_bot_protection` already receives `Option<&SiteBotConfig>`; resolve
   site over global with the existing `inherit` semantics.
4. Exemptions apply to the `Challenge` and `Tarpit` classes only. A confirmed
   AI crawler still gets 403 on an exempt path — an exemption must not become
   a bypass for the class the site explicitly blocks.

### D. Method handling

`HEAD`/`OPTIONS` and `Range`/conditional requests follow the operator's
`exempt_methods`; nothing is hardcoded. A shipped default exemption list would
be the same failure mode this campaign exists to remove, so the default is
empty and the docs show the health-check example.

## Tests

- `spoofed_googlebot_from_an_unverified_ip_is_challenged` — fake verifier
  returns `Unverified`.
- `verified_crawler_is_allowed_even_with_a_scraped_ua`.
- `resolver_failure_keeps_todays_behaviour` — `Unknown` -> allowed.
- `crawler_verification_allow_disables_the_check`.
- `crawler_cache_positive_and_negative_ttl`.
- `queue_full_returns_unknown_without_blocking`.
- `site_bot_override_replaces_the_ai_list_and_scraper_list`.
- `exempt_path_does_not_bypass_ai_blocking`.
- `none_user_agent_follows_the_empty_ua_path_when_verification_is_enforced`.

## Exit criteria

- A spoofed Googlebot UA from a non-Google address is challenged (or blocked,
  per config); a client that passes PTR and forward confirmation is allowed.
- Metrics expose verification cache hit/miss and queue-depth counters.
- The shipped AI list contains every token above.
- `docs/BOT_PROTECTION.md` documents the three verification modes, the TTLs,
  the replace-not-extend rule and the exemption semantics.

## Risks and non-goals

- **DNS latency.** The request path never waits: the first request from a new
  crawler IP is `Unknown` (allowed) and refreshes in the background. Under
  load the queue drains and results stay `Unknown` — the check degrades to
  today's behaviour, never to a stall.
- **rDNS is not authentication.** An attacker who controls both the PTR and
  the forward zone can still spoof; this raises the cost from one header to
  two zones. Say so in the docs; do not call it proof of ownership.
- **Non-goal: published IP-range verification.** A later phase can combine
  ASN data with published ranges; the trait leaves room.
- **Non-goal: per-site verifier configuration.** Verification policy is
  global; per-site lists are content, not identity.
