# Lifecycle Phase 02: Static Representation Truthfulness

Status: **PLANNED** (2026-11-24). No code changes.
Audit: finding **F2** (High) of
`plans/waf_static_lifecycle_corrective_roadmap.md`.
Registered in: `plans/roadmap.md`.
Campaign: `plans/waf_static_lifecycle_corrective_roadmap.md`.
Predecessor: none.
Depends on: nothing. Decision **D2** (strong per-representation ETag over the
served bytes) was signed off 2026-11-24.

## The finding

`StaticHandler::serve` computes response metadata from the **source** file and
then returns a **different** body:

- `crates/synvoid-static-files/src/lib.rs:539-542` — `Content-Type`,
  `Content-Length` from `body.len()` (the source bytes), and the source `etag`;
- `:565-576` and `:579-590` — a `.br`/`.gz` sidecar, when present, is read and
  returned with `Content-Encoding` added but the source `Content-Length` and
  `ETag` retained;
- `:659-663` — the CPU-minified/precompressed body is returned with the same
  header vector;
- `crates/synvoid-http/src/static_backend_dispatch.rs:51-56` — headers are
  copied into the response builder verbatim; nothing recomputes the length.

`enable_compression` defaults to `true` (`lib.rs:153`) and `use_precompressed`
is that flag (`:557`), so the sidecar branch is default-on wherever a `.br` or
`.gz` sidecar exists. The failure is one of HTTP framing truthfulness: a body
shorter than its declared `Content-Length` is either truncated by the writer or
rejected by it, and a strong `ETag` that identifies the source while the body is
a different representation makes conditional requests unsound. The exact writer
reaction was not measured in the review and is the first thing this phase
establishes.

## Design

### A. Choose the body first, then describe it

Refactor `serve` so a single `Representation` value is produced before headers
are built:

```rust
struct Representation {
    body: Bytes,
    encoding: Encoding,      // Identity | Gzip | Br
    minified: bool,
    source_etag: String,
}
```

`Content-Length` is then `representation.body.len()` in every branch. Delete the
early `Content-Length`/`ETag` pushes at `:541-542`; keep `Content-Type` and
`Last-Modified` (they describe the source and remain true for every variant).

### B. Validators

Per **D2** (signed off 2026-11-24), the validator is a **strong** ETag over the
served bytes: `ETag` = digest of `representation.body`. There is no
weak-validator fallback, and the validator must not be composed from source
metadata alone — two different bodies must not share an ETag.

To keep this affordable, compute the digest once per representation generation
and store it with the cached entry. Phase 03 puts the source version in the
cache key, so the digest is reused for every request served from that
generation: the cold path pays one hash per regenerated representation, and the
steady-state path reads the stored digest. `sha2` is already a dependency of
`synvoid-static-files`, so no crate is added.

Add `Vary: Accept-Encoding` to **every** response from a handler that can serve
more than one encoding, including the identity path.

Conditional handling (`if-none-match`, `if-modified-since`) must evaluate the
validator for the representation that *would* be served for this request's
`Accept-Encoding`; a request without `Accept-Encoding` must not 304 against a
gzip validator.

### C. Ranges

Range handling currently happens before variant selection. A byte range of a
gzip stream is not a range of the resource the client asked for. Restrict
`Range` to the identity representation:

- if `Range` is present and a compressed representation would otherwise be
  chosen, serve identity (`200`/`206` as appropriate) and say so in `Vary`;
- never return `206` with content that is not a byte range of the identity
  body.

### D. Sidecar path

The precompressed sidecar branch keeps its behaviour (serve the sidecar when
present and newer than the source) but must now flow through the same
`Representation`, gaining the correct length and validator. If a sidecar is
older than its source, treat it as absent and fall through — today it is served
regardless.

### E. First step: establish the writer's reaction

Before changing behaviour, add one test that serves a 1 KB text file with a
`.gz` sidecar and asserts what the client actually receives. This records the
current failure mode (truncation, framing error, or honoured length) and gives
the phase a regression proof. Do not "fix" the header without this baseline.

## Test plan

1. **Identity**: `Content-Length == body.len()`; no `Content-Encoding`; `Vary`
   present when other variants exist.
2. **Sidecar gzip/br**: declared length equals the compressed file length;
   `Content-Encoding` matches; `ETag` differs from the identity ETag.
3. **Minified identity**: length equals the minified body; `ETag` identifies the
   minified representation.
4. **Minified + gzip**: length equals the compressed minified body.
5. **Conditional**: `If-None-Match` with the identity validator plus
   `Accept-Encoding: gzip` returns `200`; with the gzip validator returns `304`.
6. **HEAD**: same headers as `GET`, empty body, correct `Content-Length`
   (per RFC: the length the body *would* have).
7. **Range + Accept-Encoding: gzip**: returns identity `206` with a range of the
   identity bytes, never a slice of the gzip stream.
8. **Stale sidecar**: sidecar older than source is not served.
9. **Regression baseline**: the test from step E stays, asserting the fixed
   behaviour.

## Acceptance criteria

- For every representation the handler can return, `Content-Length` equals the
  number of bytes in the returned body.
- `ETag` identifies the representation it is served with; 304 is returned only
  when the presented validator matches that representation.
- `Vary: Accept-Encoding` is present whenever the response depends on it.
- No `206` ever carries a compressed or minified body.
- The regression baseline test records the corrected wire behaviour.

## Risks

- Hashing large bodies costs CPU on the cold path. The digest is stored with
  the cached representation (Phase 03), so it is paid once per generation
  rather than once per request; measure the cold path for large assets and
  record the number instead of assuming it is acceptable.
- Clients that cached under the old (source) `ETag` will revalidate once; that
  is a normal consequence of correcting a validator, and must be noted in
  `docs/RELEASE.md` if this ships in a release with cache expectations.
- Changing `Vary` on the identity path can reduce CDN hit rates; it is still
  required for correctness.

## Out of scope

- The HTTP/1 writer's framing rules.
- Precompressed sidecar **generation** (a separate operator workflow).
- Minifier cache identity (Phase 03).
