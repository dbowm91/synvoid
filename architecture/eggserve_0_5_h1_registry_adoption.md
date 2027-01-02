# EggServe 0.5 native inbound H1 integration

The root application's native H1 runtime and the existing qualification
fixtures pin the released registry artifacts `eggserve-server =0.5.4`
and `eggserve-primitives =0.2.6` from source revision
`1c9e92a03302a151b4eae8a523f783fa8808f74e`.

| Artifact | Registry archive SHA-256 |
| --- | --- |
| eggserve-server 0.5.4 | `cdab9456549ee6115cdaf336a89f0269d76b31d15f0e4db594426a805fd9d70e` |
| eggserve-primitives 0.2.6 | `dece49a3aa9d0d31293ef8cfad9383479e4443797e804cb24f25948c7a36384d` |

Both pins retain disabled default features. Only the existing
`http-interop` primitive capability is enabled at the root adapter;
the EggServe server's TLS, HTTP/2 and Tower features remain disabled.
SynVoid owns TLS handshakes, admission, WAF, all externally projected
deadlines/limits, request-routing policy, metadata and tunnel decisions.
EggServe remains the HTTP/1 wire runtime. The H2, H3, QUIC, mesh and
TLS provider paths are not migrated by this pin refresh.

The existing qualification suites serve as the compatibility
contract: body adaptation and scanning, response-stream/trailers,
WebSocket/tunnel capability, terminal WAF close, malformed/oversized
requests, fragmented and abandoned bodies, keepalive and connection
shutdown, real plaintext and TLS-H1 loopback, H2 negotiation
regression and TLS/plaintext policy parity.

The branch-only qualification workflow runs the native tests at their
original crate/root entry points and verifies the narrow dependency
feature profile. The September queue-all assertion predates the
December admission hardening (#56), where SynVoid changed request
admission to a nonblocking capacity check. Its replacement holds one
real upstream exchange on each lane in turn and verifies that concurrent
excess requests on both lanes receive 503 before the holder is released,
then that both lanes recover. No runtime admission policy is changed. This is not a strict post-quantum
algorithm policy or CNSA compliance claim.
