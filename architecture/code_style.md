# Code Style and Comments

Binding house style for first-party Rust code. Enforced by the
`comment_house_style` repository guard, `cargo fmt --all -- --check`, and
`cargo clippy --workspace --all-targets --profile ci -- -D warnings`.
Operational quick reference: [`code_style` skill](../.opencode/skills/code_style/SKILL.md).

## Comments

The rule: comments explain *why* or a non-obvious contract, not *what* the
next line does. Prefer expressive names, types, and small functions; keep
comments short, concrete, and true.

- One short comment may introduce a coherent block. Do not narrate a block
  line by line.
- Inline `//` runs must stay at most 6 consecutive lines. Doc comment runs
  (`///`, `//!`) must stay at most 10 consecutive lines. Longer explanations
  belong in `architecture/` or `docs/`.
- Public items get a concise contract doc comment (one short paragraph is
  usually enough). Private helpers only get a comment for a non-obvious
  invariant, borrow rule, or safety requirement.
- Keep `# Safety` sections on unsafe APIs, and keep concise invariant notes for
  security boundaries, fail-closed behavior, constant-time checks, file
  permissions, and documented performance semantics (borrowed WAF inputs,
  `BufferPool` length semantics, exact-once release, and similar).
- Reference an RFC, standard, or relevant design doc with a short link and a
  one-line explainer. Do not copy documentation prose into comments.
- Never reference planning artifacts in code comments: no phase, wave,
  iteration, or part labels; `plans/` paths; roadmaps; closeouts; audit/finding
  IDs; campaign dates; or "previously / moved in ..." history. Git history is
  the history.
- No commented-out code, `TODO`/`FIXME`/`XXX` placeholders, or decorative
  separator banners.
- Delete stale or wrong comments, or rewrite them against current code. Never
  append a newer correction beside an old comment; replace the old one.
- Preserve doctest code fences in doc comments; trim prose around them.

## Rust Style and Readability

- `rustfmt` and `clippy -D warnings` are the floor. Do not add new `#[allow]`
  attributes without a specific reason; fix the code first, then use the
  narrowest item-level allow. New code must not add file- or module-wide
  allows.
- Follow the Rust API guidelines: meaningful names, minimal visibility,
  borrowing over cloning, `Result`/`Option` combinators, typed errors where an
  owning error type exists, and derives over manual impls.
- Keep functions focused and modules cohesive. Extract helpers for distinct
  phases, but never add per-request allocation, extra locking, or indirection
  on hot paths; performance and resource use outrank readability. Ugly but
  measurably faster code is acceptable when the trade-off is commented once.
- Remove dead code instead of feeding it `#[allow(dead_code)]`; mark test-only
  helpers `#[cfg(test)]`.
- Respect the composition boundaries in `AGENTS.md`: request paths consume
  narrow traits; concrete infrastructure stays in composition roots.

## Enforcement

- Guard: `tools/synvoid-repo-guards/tests/comment_house_style.rs` rejects
  planning artifacts, long comment runs, decorative separators, placeholders,
  and comment-budget regressions.
- Skill: `.opencode/skills/code_style/SKILL.md` is the agent checklist for
  writing or editing comments and formatting code.
- Plan: `plans/code_quality_and_comment_house_style_roadmap.md` records the
  baseline, sweep, and verification evidence.
