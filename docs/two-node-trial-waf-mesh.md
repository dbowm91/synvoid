# Two-node trial: WAF on mesh-backed sites

Mesh-backed sites use the same **buffered WAF** path as local upstream sites: `http_request_postlude` runs `maybe_handle_buffered_request_waf_core` before `BackendDispatchContext` and `maybe_handle_mesh_backend`.

## Trial site setup (deadpool edge → Pi origin)

1. Site uses `[proxy.backend] type = "mesh"` with `upstream = "trial-static"` (mesh service id).
2. Pi origin lists `trial-static` in `[tunnel.mesh.local_upstreams]` pointing at `http://127.0.0.1:19001`.
3. `[bot] enabled = false` on the trial site so Mozilla UA is not tarpitted during payload tests.
4. Use trial TLS: `https://trial.two-node.invalid:18443` with `--resolve` and the test CA.

## curl matrix (from deadpool)

Replace `CAPATH` with `~/synvoid-two-node/certs` and use a browser-like UA.

```bash
BASE="https://trial.two-node.invalid:18443"
CURL="curl -s --resolve trial.two-node.invalid:18443:127.0.0.1 --cacert $CAPATH/ca.crt -A Mozilla/5.0"
```

| Test | Path | Expected |
|------|------|----------|
| Clean | `/` | **200**, body from Pi backend (`node=rasp10`) when mesh paired |
| SQLi | `/?id=1' OR 1=1--` | **403**, SynVoid WAF block page |
| XSS | `/?q=<script>alert(1)</script>` | **403** |
| Path traversal | `/..%2F..%2F..%2Fetc%2Fpasswd` | **403** |
| SQLi (POST body) | `POST /api` body `id=1' OR 1=1--` | **403**, body inspected before mesh |
| Spoofed client IP | `GET /` with `X-Forwarded-For: 203.0.113.9` and `Forwarded: for=203.0.113.9` | **200** when clean; mesh preface uses the **socket** peer, not those headers |

Blocked responses must originate at the **edge** WAF before the mesh proxy forwards to the origin.
Client-supplied `X-Forwarded-For` / `Forwarded` headers are stripped on the mesh hop; the origin sees identity from the authenticated service-target preface.

## Automation

- `cargo test --test mesh_waf_before_backend_guard --profile ci` — pipeline order guard.
- Full payload behavior is proven on the two-node hosts (this doc).