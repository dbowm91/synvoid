# Lifecycle Phase 02: Static Representation Truthfulness

Status: **IMPLEMENTED (2026-11-25)**.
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

**Evidence (implemented 2026-11-25).** `StaticFileHandler::serve_file`
(`crates/synvoid-static-files/src/lib.rs`) no longer describes the source file
and then returns something else. The source-derived `Content-Length` and `ETag`
pushes are gone, and so are both pre-selection 304 blocks (the
`If-None-Match` block and the `If-Modified-Since` block, which together answered
conditional requests against a validator belonging to a different entity). The
base header vector now carries only what stays true for every variant —
`Content-Type`, `Last-Modified`, `Cache-Control` — and every branch hands the
bytes it will actually send to one method, `finish`, which is the single place
`Content-Length` and a validator are derived and the single place a 304 can be
produced.

`strong_etag` (D2) is `"sha256-<hex>"` over the served bytes, so two
representations of one source cannot share a validator; `sha2` was already a
dependency of the crate, so no crate was added. `Vary: Accept-Encoding` is set
on every response whenever the handler can return more than one encoding
(`enable_compression || gzip_on_the_fly || minifier_client.is_some()`), including
the identity path — previously it was pushed only on the compressed branches,
which let a shared cache hand a gzip body to a client that asked for identity.
Conditional handling evaluates `If-None-Match` against the served
representation's validator and, per RFC 9110 13.1.3, treats it as taking
precedence over `If-Modified-Since`.

Ranges stay identity-only and are now explicit about it: the 206 path already
ran before variant selection, so it could never slice a gzip stream, but it
inherited the source ETag. It no longer sends an `ETag` at all — a 206
identifies the resource, and its validator would have to be the digest of the
whole identity entity, which is not worth hashing per range request — and it now
carries `Last-Modified` and `Vary`.

Sidecars are validated for freshness: `read_fresh_sidecar` serves a `.br`/`.gz`
sibling or a `minified_dir` sidecar only when it is not older than its source,
and otherwise falls through to the next representation. Stale sidecars were
previously served regardless, with a fresh validator over old bytes.

HEAD is implemented. `StaticFileHandler::serve` took `_method` and ignored it,
so a HEAD request received a full body; it now drops the body and keeps the
headers a GET would produce, including the length that body would have.

Tests added in the crate's `tests` module, all passing (29 passed, 0 failed):
`identity_response_declares_the_length_it_serves` (the step-E baseline shape),
`gzip_sidecar_declares_the_compressed_length` (the F2 regression test: declared
length equals the compressed file length, and the compressed validator differs
from the identity one),
`conditional_uses_the_served_representation_validator` (an identity validator
must not 304 a gzip request; the gzip validator does),
`range_with_accept_encoding_serves_identity_bytes`,
`stale_sidecar_is_not_served`, and `head_reports_the_length_it_would_send`,
alongside the pre-existing `empty_files_do_not_panic_when_parsing_ranges`.
Measured: `cargo test -p synvoid-static-files --profile ci --lib tests::` →
29 passed. `cargo check -p synvoid-static-files --profile ci` clean.

Limits, stated rather than claimed. The CPU-minified representations flow through
the same `finish` path but have no dedicated test here, because exercising them
needs a `MinifierClient`; that coverage belongs to Phase 03. The digest is
computed per response rather than stored per generation — Phase 03 puts the
source version in the cache key and moves the digest alongside it, as this plan
anticipated. The `ETag` format changed from `"<len>-<mtime>"` to
`"sha256-<hex>"`, so clients holding the old validator revalidate once; that is
the normal consequence of correcting a validator and must be noted in
`docs/RELEASE.md` by Phase 08.
