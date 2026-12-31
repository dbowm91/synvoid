//! Buffered HTTP requests are WAF-checked before backend dispatch, including
//! `BackendType::Mesh`. Staging verifies SQLi/XSS/path traversal on deadpool
//! when the site uses `[proxy.backend] type = "mesh"` (see
//! `docs/two-node-trial-waf-mesh.md`).

#[test]
fn buffered_waf_runs_before_backend_dispatch() {
    let postlude = include_str!("../crates/synvoid-http/src/http_request_postlude.rs");
    let waf_pos = postlude
        .find("maybe_handle_buffered_request_waf_core")
        .expect("postlude must run buffered WAF");
    let backend_pos = postlude
        .find("BackendDispatchContext")
        .expect("postlude must build backend dispatch context");
    assert!(
        waf_pos < backend_pos,
        "WAF decision must precede backend dispatch (mesh sites share this path)"
    );
}

#[test]
fn mesh_backend_is_reached_from_backend_dispatch() {
    let dispatch = include_str!("../crates/synvoid-http/src/backend_dispatch.rs");
    assert!(
        dispatch.contains("maybe_handle_mesh_backend"),
        "mesh backend must be wired in backend_dispatch after WAF in the postlude"
    );
}
