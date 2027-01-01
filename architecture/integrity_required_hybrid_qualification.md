# Required-hybrid integrity qualification contract

Status: controlled primitive and admission evidence only. This document does
not define a new cryptographic protocol or activate a required-hybrid profile.
The current legacy browser and mesh routes remain unchanged.

## Current ownership and blocking mismatches

The configured global-node HTTP key-exchange router resolves
`/mesh/key-request` and `/mesh/key-confirm` to
`synvoid-mesh::mesh::passover_key_exchange`. The separate
`synvoid-integrity::protocol::SessionKeyManager` is not that handler.

The current implementations cannot be represented as one authenticated hybrid
exchange:

- The pass-over offer carries the origin's X25519 key and origin signature.
  The global node separately encapsulates ML-KEM to the client's key, then
  reconstructs X25519 with its own configured private key in confirmation.
  The origin's signed fields do not bind the global KEM ciphertext.
- The native HTTP offer serializes `ml_kem_ciphertext`; the WASM client
  deserializes `server_ml_kem_ciphertext`. The client also encodes X25519 as
  hex, while native HTTP confirmation decodes URL-safe unpadded base64.
- WASM confirmation omits the client Ed25519 identity required by the native
  HTTP handler and does not validate the confirmation response. The native
  handler can derive a classical key when pending KEM material is absent.
- The native pass-over and WASM key schedules differ. The dormant
  `SessionKeyManager` uses yet another schedule, stores an encapsulated
  shared secret as if it were a decapsulation key, and attempts to
  decapsulate it at confirmation.

ML-KEM itself is not the same problem: final FIPS 203 ML-KEM-768 is available
on both native AWS-LC and the WASM RustCrypto backend. A modified ciphertext
of exactly the correct length normally produces a different secret through
implicit rejection, not a parse error. Successful decapsulation is not proof
of possession of the same key or proof of session authentication.

## Versioned strict policy (not implemented)

Reserve a distinctly negotiated, authenticated required-hybrid profile; do not
infer that policy from the presence of an optional legacy field. Independent
client and server policy must reject a missing, unknown, or different negotiated
profile. Keep legacy interoperability separate and never retry legacy after
the strict profile has been selected.

Before activation, review a standardized hybrid KEM/key schedule (including
its security properties and exact encoding) and agree one authoritative
origin/global ownership model. A reviewed transcript must bind the negotiated
profile and version, both identities, intended mesh, nonces, session and key
identifiers, expiration, both classical public keys, KEM public key and
ciphertext. Anchor verification in independently trusted keys, not a key sent
with its own signature. Require explicit authenticated confirmation of the
same transcript and key from both peers before committing any established
session or reporting success. Bind the initial and confirmation inputs to
one bounded, expiring, single-use pending record; refuse unknown, expired,
mismatched, concurrent, or replayed confirmation. Erase rejected and expired
key material. Validate the complete message and lengths before allocating or
performing expensive crypto. Reject noncontributory classical inputs.
Missing KEM, invalid encoding/key, key generation or encapsulation failure,
confirmation failure, and mismatched derived material must be terminal in
the strict profile without any classical fallback.

A subsequent change must qualify an actual authenticated exchange with
positive and negative cross-backend peer cases, then independently verify the
deployed browser route, origin/global key binding, failure status, and
isolation. Do not use this primitive test as proof of full post-quantum
authentication, CNSA compliance, or production readiness. Signature
migration is separately required.

## Controlled evidence

- The existing native HTTP handler test calls confirmation without the
  client identity used by the legacy WASM request; no session may establish.
- Native encapsulation helper tests exercise real ML-KEM and malformed public
  keys.
- The standalone local native fixture consumes one bounded public key from
  stdin. The Node test invokes the actual built wasm-bindgen module with a
  freshly generated WASM keypair, sends its public key to the native AWS-LC
  fixture over a local pipe, then verifies identical secrets. Missing and
  truncated inputs, same-length ciphertext modification, and a wrong
  decapsulation key are checked separately. No production keys, network
  connections, external origin services, or browser route activation are used.

The Node lane proves the generated WASM module's primitive boundary, not
browser fetch, origin trust, or end-to-end handshake behavior.

## ML-KEM-1024 preparation

The isolated `MlKem1024Client` WASM API now provides the FIPS 203 category 5
parameter set alongside the existing ML-KEM-768 API, behind a build-time
qualification-only feature. It is absent from default builds and not called
by any existing browser path. Fresh entropy is required; the RustCrypto key owns its
zeroizing decapsulation state and the WASM class exposes only its public key
until one decapsulation consumes the owner. This avoids copying the secret
key into a JS object, but browser/WASM memory is not isolated from hostile JS.
A returned shared secret is only primitive output, never session success.
The controlled actual WASM/native-test lane verifies the 1024 wire lengths
and rejects a 768-sized key or ciphertext, malformed/noncanonical keys,
same-size tampering (different secret), wrong keys, and reuse after success
or parse rejection. It does not yet implement the authenticated strict
profile or change the existing deployed 768/legacy behavior.
