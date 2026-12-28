---
name: code_style
description: House style for Rust comments and code readability in SynVoid - minimal why-only comments, no planning artifacts, standard Rust conventions, and the comment guard.
---

# Code Style

Use this skill before writing or reviewing comments or Rust code style.
Binding rules: [`architecture/code_style.md`](../../../architecture/code_style.md).
Guard: [`comment_house_style.rs`](../../../tools/synvoid-repo-guards/tests/comment_house_style.rs).

## Comment rules

1. **Why, not what.** Keep a comment only for a non-obvious reason, invariant,
   safety requirement, borrow/lifetime constraint, protocol reference, or
   performance trade-off. If the code says it already, delete the comment.
2. **One place, short.** Inline `//` runs: max 6 consecutive lines. Doc runs
   (`///`, `//!`): max 10 consecutive lines. Summarize a block once instead of
   annotating each line.
3. **No planning artifacts.** Never write phase/wave/iteration/part labels,
   `plans/...` links, roadmap/closeout references, audit/finding IDs, campaign
   dates, or history such as "previously", "moved in phase X", or "fixed in Y".
   Git history and `plans/` hold history.
4. **No placeholders or carcasses.** No `TODO`/`FIXME`/`XXX`, commented-out
   code, or decorative `// ----` / box-drawing separator banners.
5. **Replace, do not accumulate.** When behavior changes, rewrite or delete the
   stale comment. Never append a newer explanation beside an outdated one.
6. **Keep the load-bearing comments.** Preserve and keep concise: `# Safety`
   sections on unsafe APIs, security invariants (constant-time compare,
   fail-closed, permissions, custody boundaries), RFC links with a one-line
   explainer, and performance-critical semantics (borrowed WAF inputs,
   `BufferPool` length-vs-capacity, exact-once release).
7. **Doc comments are contracts.** Public items get a concise description of
   behavior and obligations. Keep doctest fences; trim prose around them.
8. **Documentation links are welcome, short.** A one-line link to an RFC or a
   relevant `architecture/*.md`/`docs/*.md` file is acceptable; do not paste
   the document into code.

Good:

```rust
// Fail closed: an unreadable key file must not fall back to an empty store.
let key = load_key(&path)?;

// RFC 8446 section 4.1.3: reject legacy record versions on the wire.
if version < TLS12 { ... }
```

Delete:

```rust
// Phase 35: moved to synvoid-utils (see plans/refactor_roadmap.md)
// Increment the counter.
counter += 1;
// ------------------------------------------------------------------
```

## Rust style

- Run `cargo fmt --all` and keep `cargo clippy --workspace --all-targets --profile ci -- -D warnings` clean.
- Do not add `#[allow(...)]` to silence a fixable lint. If an allow is truly
  required, scope it to the single item and state the reason in a short comment.
- Prefer ownership/borrowing over cloning, combinators over manual matches,
  derives over manual impls, minimal visibility, and typed errors where the
  crate already owns an error type.
- Extract helpers for distinct phases when readability improves, but keep
  request/data-path code allocation-free and lock-free as before: performance
  and resource use outrank readability.
- Remove dead code; use `#[cfg(test)]` for test-only helpers instead of
  `#[allow(dead_code)]`.
- Respect composition boundaries in `AGENTS.md` (narrow traits on request paths).

## Verification

```bash
cargo test -p synvoid-repo-guards --test comment_house_style --profile ci
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --profile ci -- -D warnings
```
