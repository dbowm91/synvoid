# Reload Phase 07: Records Reconciliation and the Static Range Defects

Status: **IMPLEMENTED (2026-11-30)**.
Audit: findings **R10** and **R11** (Low) of
`plans/waf_reload_truthfulness_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_reload_truthfulness_corrective_roadmap.md`.
Predecessor: `plans/waf_static_lifecycle_phase_08_guards_docs_closeout.md`
(the records it produced are the ones this phase corrects) and
`plans/waf_static_lifecycle_phase_02_static_representations.md` (its framing
work is correct; the range parser it kept is not).
Depends on: Phase 02 (profile wording) and Phase 04 (snapshot wording) for the
documentation half; the static half is independent.

**Evidence (implemented 2026-11-30).** A: `docs/testing/verification-contract.md`
now states the gate is 56 steps / 58 Cargo invocations, points at
`cargo xtask verify --dry-run` for the exact commands instead of a stale copied
list, and has rows for the six campaign steps; the historical Phase 1 timing
table is labelled as such and the stale counts in §8/§13/§15 are corrected.
`tools/synvoid-repo-guards/tests/verification_contract_guard.rs` derives the
step and invocation counts from `tools/xtask/src/verify.rs::verify_steps()` and
fails on a mismatch, on a missing campaign-step row, or on an `IMPLEMENTED`
phase plan without an `**Evidence**` block. B: the predecessor roadmap's F15
row is `Resolved` (D4 landed 2026-11-30), its Phase 03 plan has an evidence
paragraph, and the historical closeout carries a forward pointer to this
campaign. C: `parse_range` handles `bytes=-N` (last N bytes, `N == 0` rejected,
`N >= size` selects the whole file) and the 206 branch stays identity-only with
no ETag. D: directory listings declare `Content-Length`; they deliberately omit
an ETag because the renderer embeds relative modification times ("Just now"),
so a validator would change on every request. E: a zero-byte sidecar is treated
as absent and the caller falls back to identity. F: `If-None-Match` compares
comma-separated tags exactly with an optional `W/` prefix and accepts `*`.
G: `stop_timeout_aborts_joins_and_always_clears_pause_state` now asserts a
task-side drop signal observed before `stop` returns (mutation-verified: with
`abort_and_join` reduced to `abort()` it fails), `stop_is_idempotent_after_task_has_been_joined`
now starts and joins a real task before the repeated stops, and
`poisoned_compression_queue_sets_degraded_stats_and_metric` also drives
`process_compression_queue` so the consumer-side poison branch is covered.
Evidence: `cargo test -p synvoid-static-files --lib` — 37 passed
(`suffix_range_returns_the_last_n_bytes`,
`suffix_range_larger_than_the_file_returns_the_whole_body`,
`zero_byte_sidecar_is_not_served`,
`if_none_match_requires_an_exact_tag`,
`directory_listing_declares_its_length`);
`cargo test -p synvoid-honeypot --lib` — pass, including the two hardened stop
tests; `cargo test -p synvoid --lib --profile ci response_builder` — 24 passed;
`cargo test -p synvoid-repo-guards --test verification_contract_guard` — 3
passed.

## The findings

**R10 — the campaign's records contradict themselves.**
`docs/testing/verification-contract.md` says "equivalently, the raw commands
(22 Cargo invocations)" at `:53`, but its Budget section still says "Cargo
invocations: 10 (fmt + deny + 8 Cargo invocations)" at `:138`. The raw block
also omits roughly seventeen pre-existing suites that `verify_steps()` runs,
so following it does not execute the contract it claims to be equivalent to.
The "what it proves" table (`:105-118`) has no rows for the six steps the
campaign added. Separately, the closed roadmap's finding index still labels
F15 `Unverified` (`plans/waf_static_lifecycle_corrective_roadmap.md:67`)
although the header says COMPLETE and the closeout records the D4 fix, and
`plans/waf_static_lifecycle_phase_03_minifier_cache_identity.md` has no
`**Evidence**` block although the campaign touched its header.

These are record defects, not code defects. They matter because the contract
document is the operator-facing claim about what the gate covers, and a reader
who follows the raw block skips half the gate.

**R11 — the static response path has four pre-existing truthfulness gaps.**
They are not regressions of the closed campaign — the audit found them while
checking the campaign's "every branch funnels through `finish`" claim, and the
range parser is unchanged from `HEAD`. They are scheduled here because they
sit in the same response path and are cheap to close.

1. `Range: bytes=-N` never returns 206. `parse_range`
   (`crates/synvoid-static-files/src/lib.rs:797-828`) parses the suffix count
   as the end offset: `start = size - N - 1`, `end = N`, so `start > end` and
   the parser returns `None`; the request falls through to a 200 with the whole
   body. A download manager asking for the tail gets the head. For `N >=
   size`, the same path returns `None`.
2. Directory listings bypass the representation funnel. `serve_directory`'s
   200 branch (`:935-942`) returns `Content-Type` and `Cache-Control` only, no
   `Content-Length` and no validator, unlike every file branch.
3. A zero-byte `.gz`/`.br` sidecar is served as valid compressed content with
   `Content-Encoding` and a truthful length of 0. A truncated sidecar (build
   interrupted) produces a client decode error instead of falling back to
   identity.
4. `If-None-Match` uses `header.contains(etag)` (`:769`), so any header value
   that contains the tag as a substring — including a longer quoted tag —
   yields a 304. The weak comparison the spec requires for `If-None-Match` is
   `W/"tag"` against `"tag"`, not arbitrary substrings.

## Design

### A. Regenerate the contract document

In `docs/testing/verification-contract.md`:

- Replace the "raw commands" block with either (a) the exact list generated
  from `tools/xtask/src/verify.rs::verify_steps()`, or (b) a statement that
  `cargo xtask verify` is the contract and the block is illustrative, deleting
  the word "equivalently". Prefer (a) so a copy-paste reader runs the gate.
- Fix the budget line to the same count as the header. The gate is 56 steps;
  the number of *Cargo invocations* is a subset (some steps are `test "$(...)"
  --list` floor checks and script steps), so count it from the source rather
  than guessing. State the step count and the invocation count separately:
  "56 steps, N Cargo invocations".
- Add rows to "what it proves" for the six campaign steps: reload generation
  and state carry, static representation truthfulness, minifier cache identity,
  worker path containment, rule-feed apply, honeypot shutdown drain.
- If the six steps are renamed or merged by this campaign's phases, update the
  rows in the same edit.

### B. Correct the predecessor's records

- `plans/waf_static_lifecycle_corrective_roadmap.md:67`: change the F15 row's
  `Unverified` marker to `Resolved` and note "D4 landed 2026-11-30; evidence in
  the closeout and `reload`/cache tests". Do not rewrite the finding text; the
  index records what was known at review time, the column records the outcome.
- `plans/waf_static_lifecycle_phase_03_minifier_cache_identity.md`: add the
  `**Evidence (implemented 2026-11-26).**` paragraph between the metadata
  block and the first `##` heading, summarising what the file already says in
  its body (cache key, deleted writers, sweep, reconcile, F15/D4). Do not
  invent new claims; this is a structural catch-up.
- Add a pointer at the top of
  `architecture/waf_static_lifecycle_corrective_closeout.md`:
  "Phase 01 was reopened 2026-11-30 by the reload-truthfulness audit; see
  `plans/waf_reload_truthfulness_corrective_roadmap.md`. Phases 02–08 remain
  as recorded." This keeps the historical closeout readable without rewriting
  its claims.
- In `plans/roadmap.md`, the predecessor's section keeps its status but links
  forward to this campaign's section (the registry edit for this campaign is
  made when the roadmap is registered, not in Phase 07).

### C. Fix the suffix range

In `parse_range`, handle the suffix form before parsing `parts[1]` as an end:

```rust
if parts[0].is_empty() {
    let suffix_len: u64 = parts[1].parse().ok()?;
    if suffix_len == 0 {
        return None;
    }
    if suffix_len >= file_size {
        return Some((0, file_size - 1));
    }
    return Some((file_size - suffix_len, file_size - 1));
}
```

Keep the existing `start`/`end` path for `bytes=a-b` and `bytes=a-`, and keep
the `206` branch identity-only with no `ETag` (the closed campaign's decision).
The `Content-Range` is computed from the returned pair, so it becomes correct
with no other change.

### D. Give listings a truthful representation

Either route the generated listing body through a small in-memory `finish`
variant that sets `Content-Length: body.len()` and a strong `ETag` over the
bytes (keep `Cache-Control: no-cache`), or explicitly record listings as
exempt from the representation contract in the phase 02 plan and add a test
asserting the response carries no `Content-Length` and relies on transport
framing. Prefer the first: listings already have a stable body for a stable
directory, and an ETag lets a conditional request save the body. Do not add
`Vary` unless compression is negotiated for listings (it is not today).

### E. Treat an empty sidecar as absent

In `read_fresh_sidecar`, after the metadata/age checks, return `None` when
`len == 0`; log at debug with the path once. The caller then falls back to
identity (or on-the-fly compression), which is the same path as a missing
sidecar. Do not add gzip/brotli magic validation in this phase: a non-empty
corrupt sidecar is a build error the operator should see, and the framing is
truthful even when the payload is not.

### F. Compare `If-None-Match` tags, not substrings

Split the header on commas, trim, strip an optional `W/`, and compare the
quoted tag exactly; accept `*` as a match. This keeps the spec's weak
comparison for `If-None-Match` (so `W/"tag"` matches `"tag"`) while rejecting
`"prefix-tag"`. Keep `If-None-Match` precedence over `If-Modified-Since`.

### G. Harden the three weak Phase 07 tests

The audit found three tests that pass with only part of their fix removed:

- `stop_timeout_aborts_joins_and_always_clears_pause_state`
  (`crates/synvoid-honeypot/src/controller.rs:805-845`) asserts that the task
  handle is gone and the pause state cleared, but not that the aborted task was
  *joined*; `abort_and_join` can be replaced by `abort` and the test still
  passes because `StopTaskGuard::drop` also aborts.
- `stop_is_idempotent_after_task_has_been_joined` (`:893-909`) never starts or
  joins a task; it only double-stops an empty controller, so a post-join
  regression is unexercised.
- `poisoned_compression_queue_sets_degraded_stats_and_metric`
  (`src/worker/response_builder.rs:1179-1235`) poisons the enqueue path only;
  removing the consumer-side poison branch in `process_compression_queue`
  (`:900-903`) still passes.

Add the missing assertion to each (a task-side completion flag observed before
`stop` returns; a start → stop → stop sequence; a drain-side poison case), or
rename the test to the narrower behaviour it proves. This is test-only work;
no product code changes.

## Tests

Static (`crates/synvoid-static-files/src/lib.rs`):

- `suffix_range_returns_the_last_n_bytes`: 100-byte file, `bytes=-5`, assert
  `206`, `Content-Range: bytes 95-99/100`, body is the last 5 bytes.
- `suffix_range_larger_than_the_file_returns_the_whole_body`: `bytes=-500`,
  assert `206`, `0-99/100`.
- `zero_byte_sidecar_is_not_served`: create an empty `.gz` newer than the
  source, request with `Accept-Encoding: gzip`, assert identity bytes and no
  `Content-Encoding: gzip`.
- `if_none_match_requires_an_exact_tag`: `W/"<etag>"` returns 304;
  `"x<etag>"` and `"<etag>x"` return 200; `*` returns 304.
- `directory_listing_declares_its_length` (or the exemption assertion,
  depending on section D).

Records:

- A guard (extend `tools/synvoid-repo-guards` or a doc test) that the contract
  document's step count matches `verify_steps().len()` and that the six step
  names appear in the "what it proves" table. The count guard is the one that
  would have caught 22 vs 10.
- A guard that every phase plan under `plans/waf_*.md` with `Status:
  **IMPLEMENTED` has an `**Evidence**` block. If that is too broad for this
  phase, scope it to the two campaigns.

## Exit criteria

- The contract document has one step/invocation count, consistent in the
  header, the budget and the raw block; the raw block runs the gate or is no
  longer called equivalent.
- Every campaign step has a row in "what it proves".
- The predecessor's F15 row and Phase 03 evidence block match the closeout.
- `bytes=-N` returns 206 with the correct `Content-Range`;
  a zero-byte sidecar falls back to identity; a listing describes its body;
  `If-None-Match` cannot be satisfied by a substring.

## Out of scope

- The static path's metadata TOCTOU and the worker resolver's
  canonicalise-then-open race (documented residuals; they need an
  `openat`/`O_NOFOLLOW` design, not this phase).
- Compressing directory listings or adding `Vary` to them.
- Reworking the on-the-fly compression negotiation.
- Re-running the closed campaign's mutation tests; the audit already did the
  guard review.

## Risks

- The contract guard reads the step list; if `verify_steps()` becomes
  generated/renamed, keep the guard pointed at the stable public entry point
  (`cargo xtask verify --list` if it is added, otherwise the function).
- Returning a 206 for `bytes=-N` where `N >= size` is valid but some clients
  expect 200; the RFC allows both for a full-range request, and a 206 is the
  more useful answer. Record the choice in the phase evidence.
- Listing ETags change when the directory content changes, which is correct;
  if a listing embeds a timestamp, the ETag will change every request — check
  the renderer before adding the validator, and fall back to `Content-Length`
  only if it does.
