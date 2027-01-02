# EggFetch 0.5 native egress integration

The native HTTP/1.1 and HTTP/2 upstream adapter pins EggFetch Core 0.5.0
and the shared provider helper EggNet TLS 0.2.7. Both use registry
artifacts, not Git dependencies.

| Artifact | Source revision | Registry archive SHA-256 |
| --- | --- | --- |
| eggfetch-core 0.5.0 | `0dcb024ff59f9c36f4ce83cf3c0cd697b4fb530c` | `9b7cbb546e1b770b76e5ee35f84ae502596741d018fecc4cd85efa4a6f5bfe00` |
| eggnet-tls 0.2.7 | `1f5b34de650b338b34040e45733789066fbbf1d9` | `c85f4412835948f2cbead10e8934f59a358d653dc64461e98c012b6cb3e42ac6` |

Default features remain disabled on EggFetch. The native H1/H2 and
Rustls/native roots features retain the transport-only boundary;
`tls-aws-lc-pqc` enables the released PQ key-exchange capability. The
explicit shared AWS-LC provider prefers X25519MLKEM768 in both the
EggFetch and legacy Hyper adapters, retains classical groups for
interoperability, and never installs a process-wide provider. TLS
certificate and hostname verification policies, custom CA handling,
SNI and resolved-target routing remain SynVoid-owned. This is an
ordinary hybrid-preferred key-exchange profile, not a strict algorithm
allowlist, post-quantum authentication, CNSA compliance, or FIPS
validation claim.

HTTP/3, proxy, automatic redirects/retries, compression and cookies are
not enabled in EggFetch. The root application's separate QUIC transport
is not migrated by this change. Cargo.lock records the optional Quinn
edge from EggFetch, but the native egress normal dependency tree does
not resolve Quinn; the root's active Quinn feature set is unchanged.

## Qualification

Run the full transport crate tests with the locked registry graph:

```sh
cargo test --locked -p synvoid-http-client --profile ci -- --test-threads=1
cargo clippy --locked -p synvoid-http-client --all-targets --profile ci -- -D warnings
```

The differential suite uses loopback peers and observes the actual TLS
1.3 negotiated key exchange in each adapter for a hybrid-only server
and a classical-only server. The existing native tests exercise
certificate/hostname failures, hostname-only skip, custom CA, SNI and
resolved-target isolation, H1 keepalive, H2 multiplicity and trailers,
UDS, cancellation, WAF-shaped streaming and timeout/pooling contracts.
The dedicated EggFetch qualification workflow checks the feature
boundary and runs these tests independently of the broader CI gates.
