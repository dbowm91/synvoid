//! Residual Phase 02/06 guard: mesh honeypot control authorization.
//!
//! A `HoneypotControl` message is attacker-controlled wire data. The receiver
//! must resolve the sender's role and public key from the authenticated peer
//! registry, require `MeshNodeRole::GLOBAL`, verify the signature over the
//! canonical payload, check the timestamp window and request-id replay, and
//! never authorize with the message's `signer_public_key`/`source_role`.
//!
//! The decision lives in `authorize_honeypot_control` (transport-free and
//! unit-tested) and is applied by `MeshTransport::handle_honeypot_control`.
//! Comments and string literals are stripped, so this guard only sees code;
//! the module's own doc comment names the untrusted fields and must not trip
//! the "not used" assertion.

mod support;

use synvoid_repo_guards::Violations;

const HONEYPOT_CONTROL: &str = "crates/synvoid-mesh/src/mesh/honeypot_control.rs";

#[test]
fn authorization_takes_role_and_key_from_the_registry() {
    let code = support::production_code(HONEYPOT_CONTROL);
    let mut violations = Violations::new();

    let Some(decision) = support::span_between(
        &code,
        "fn authorize_honeypot_control(",
        "impl MeshTransport {",
    ) else {
        violations.push(format!(
            "{HONEYPOT_CONTROL} no longer defines `authorize_honeypot_control` as a free function; the decision must stay testable without a live session"
        ));
        violations.assert_ok("mesh honeypot control authorization");
        return;
    };

    // Identity + role come from the registered peer, not the message.
    if !decision.contains("registered: Option<(MeshNodeRole, &[u8])>") {
        violations.push(format!(
            "{HONEYPOT_CONTROL} `authorize_honeypot_control` no longer takes the registered `(role, key)` pair"
        ));
    }
    if !decision.contains("HoneypotControlReject::UnknownPeer") {
        violations.push(format!(
            "{HONEYPOT_CONTROL} no longer rejects an unregistered peer (`UnknownPeer`)"
        ));
    }
    if !decision.contains("contains(MeshNodeRole::GLOBAL)") {
        violations.push(format!(
            "{HONEYPOT_CONTROL} no longer requires `MeshNodeRole::GLOBAL` on the registered role"
        ));
    }
    if !decision.contains("MeshMessageSigner::verify_with_public_key") {
        violations.push(format!(
            "{HONEYPOT_CONTROL} no longer verifies the signature with the registered public key"
        ));
    }
    if !decision.contains("REPLAY_WINDOW_SECS") {
        violations.push(format!(
            "{HONEYPOT_CONTROL} no longer bounds the timestamp by `REPLAY_WINDOW_SECS`"
        ));
    }
    if !decision.contains("HoneypotControlReject::Unsigned")
        || !decision.contains("HoneypotControlReject::InvalidSignature")
    {
        violations.push(format!(
            "{HONEYPOT_CONTROL} lost the unsigned/invalid-signature rejections"
        ));
    }
    // The message-claimed identity fields must not be inputs of the decision.
    for claimed in ["signer_public_key", "source_role"] {
        if decision.contains(claimed) {
            violations.push(format!(
                "{HONEYPOT_CONTROL} `authorize_honeypot_control` uses the message-supplied `{claimed}`; authorization must resolve identity from the peer registry"
            ));
        }
    }

    violations.assert_ok("mesh honeypot control authorization");
}

#[test]
fn handler_resolves_the_registry_and_consumes_the_request_id() {
    let code = support::production_code(HONEYPOT_CONTROL);
    let mut violations = Violations::new();

    let Some(handler) = support::span_between(
        &code,
        "async fn handle_honeypot_control(",
        "fn honeypot_control_replay_key(",
    ) else {
        violations.push(format!(
            "{HONEYPOT_CONTROL} no longer defines `handle_honeypot_control`"
        ));
        violations.assert_ok("mesh honeypot control handler");
        return;
    };

    let flat = support::squash_whitespace(handler);
    if !flat.contains(".peers") {
        violations.push(format!(
            "{HONEYPOT_CONTROL} `handle_honeypot_control` no longer reads the transport peer registry (`.peers`); the peer must be resolved from the authenticated registry"
        ));
    }
    if !flat.contains(".get(peer_id)") {
        violations.push(format!(
            "{HONEYPOT_CONTROL} `handle_honeypot_control` no longer looks up the *authenticated* `peer_id`"
        ));
    }
    if !handler.contains("is_honeypot_control_duplicate(")
        || !handler.contains("mark_honeypot_control_seen(")
    {
        violations.push(format!(
            "{HONEYPOT_CONTROL} `handle_honeypot_control` no longer dedupes `(peer, request_id)` before applying"
        ));
    }

    let Some(call) = support::call_span(handler, "authorize_honeypot_control(") else {
        violations.push(format!(
            "{HONEYPOT_CONTROL} `handle_honeypot_control` no longer calls `authorize_honeypot_control(`"
        ));
        violations.assert_ok("mesh honeypot control handler");
        return;
    };
    if !call.contains("registered_view") {
        violations.push(format!(
            "{HONEYPOT_CONTROL} the authorization call does not pass the registered `(role, key)` view: {call}"
        ));
    }
    for claimed in ["signer_public_key", "source_role"] {
        if call.contains(claimed) {
            violations.push(format!(
                "{HONEYPOT_CONTROL} the authorization call passes the message-supplied `{claimed}`: {call}"
            ));
        }
    }

    violations.assert_ok("mesh honeypot control handler");
}
