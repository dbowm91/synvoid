# Public static sites starter

This loopback-only profile serves two independent document roots. It disables the
admin, metrics, and honeypot-port listeners and rejects unknown hosts. The
packaged default build also includes a private loopback supervisor control
service; no container ports are published by the smoke test.

With the local SynVoid image already built, run:

```sh
bash scripts/smoke-public-sites.sh synvoid:ci
```

For a real Linux deployment, replace the reserved example domains and document
roots, provision TLS, and expose only the intended HTTP(S) listeners. Keep the
control plane private. Follow [deployment](../../docs/DEPLOYMENT.md) and
[upgrade/rollback](../../docs/UPGRADE.md). This smoke does not qualify public
certificate issuance/renewal, host reboot, or binary rollback.

When you split a public edge from a private origin, see
[two-site mesh outline](../two-site-mesh/README.md) (mesh backend site sample;
loopback qualification via `scripts/qualify-mesh-static.py`).
