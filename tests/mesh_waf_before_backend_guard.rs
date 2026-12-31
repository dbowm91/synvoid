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
    let waf_in_postlude = include_str!("../crates/synvoid-http/src/http_request_postlude.rs");
    let _ = waf_in_postlude;
    assert!(
        dispatch.contains("maybe_handle_mesh_backend"),
        "mesh backend must be wired in backend_dispatch after WAF in the postlude"
    );
}

#[cfg(feature = "mesh")]
mod behavioral {
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use bytes::Bytes;
    use http::{HeaderMap, Method, StatusCode};
    use synvoid_config::{HttpConfig, MainConfig};
    use synvoid_http::{
        maybe_handle_buffered_request_waf, maybe_handle_mesh_backend, mesh_hop_client_metadata,
        mesh_hop_request_from_buffered,
    };
    use synvoid_mesh::service_target::ClientProtocol;
    use synvoid_proxy::{BackendType, ForwardedProtocol, RouteTarget};
    use synvoid_waf::attack_detection::{AttackDetectionConfig, AttackDetector};
    use synvoid_waf::WafDecision;

    fn mesh_route_target() -> RouteTarget {
        RouteTarget {
            site_id: Arc::from("trial"),
            upstream: Arc::from("trial-static"),
            site_config: Arc::new(synvoid_config::site::SiteConfig::default()),
            static_handler: None,
            backend_type: BackendType::Mesh,
            backend_socket: None,
            backend_plugin: None,
            tunnel_peer: None,
            tunnel_port: None,
            serverless_function: None,
            php_location_config: None,
            spin_app_name: None,
        }
    }

    fn noop_waf_callbacks() -> (
        impl FnMut(),
        impl FnMut(u16, u64),
        impl FnMut(),
        impl FnMut(u64),
        impl FnMut(u64),
        impl FnMut() -> u64,
        impl FnMut(u16, &str) -> String,
        impl FnMut(&str) -> String,
    ) {
        (
            || {},
            |_, _| {},
            || {},
            |_| {},
            |_| {},
            || 0,
            |code, _| format!("blocked-{code}"),
            |_| "tarpit".to_string(),
        )
    }

    async fn attack_waf_decision(
        method: &Method,
        path: &str,
        query: Option<&str>,
        headers: &HeaderMap,
        body: Option<&[u8]>,
    ) -> WafDecision {
        let detector = AttackDetector::new(AttackDetectionConfig::default());
        let (attack, _) = detector
            .check_request(
                IpAddr::from([198, 51, 100, 10]),
                method,
                path,
                query,
                headers,
                body,
            )
            .await;
        if attack.is_some() {
            WafDecision::Block(403, "SynVoid WAF".to_string())
        } else {
            WafDecision::Pass
        }
    }

    /// Mirror `http_request_postlude`: buffered WAF first, mesh backend only on pass.
    async fn edge_mesh_pipeline(
        method: Method,
        path: String,
        query: Option<String>,
        headers: HeaderMap,
        body: Arc<Bytes>,
        client_ip: IpAddr,
        mesh_invoked: &AtomicUsize,
    ) -> Option<http::StatusCode> {
        let target = mesh_route_target();
        let main_config = Arc::new(MainConfig::default());
        let http_config = HttpConfig::default();
        let method_str = method.to_string();
        let headers_for_waf = headers.clone();
        let query_for_waf = query.clone();
        let body_for_waf = body.as_ref().clone();
        let path_for_waf = path.clone();
        let method_for_waf = method.clone();

        let (
            mut on_drop,
            mut on_log,
            mut on_blocked,
            mut on_blocked_egress,
            mut on_challenged,
            mut elapsed_ms,
            mut render_block,
            mut tarpit,
        ) = noop_waf_callbacks();

        let waf_body = if body.is_empty() {
            None
        } else {
            Some(body_for_waf)
        };

        if let Some(response) = maybe_handle_buffered_request_waf(
            target.clone(),
            false,
            "trial".to_string(),
            client_ip,
            method_str,
            path.clone(),
            query,
            headers,
            waf_body,
            None,
            http_config,
            None,
            Arc::clone(&main_config),
            move || {
                let method_for_waf = method_for_waf.clone();
                let path_for_waf = path_for_waf.clone();
                let query_for_waf = query_for_waf.clone();
                let headers_for_waf = headers_for_waf.clone();
                let body_for_waf = body_for_waf.clone();
                async move {
                    attack_waf_decision(
                        &method_for_waf,
                        &path_for_waf,
                        query_for_waf.as_deref(),
                        &headers_for_waf,
                        if body_for_waf.is_empty() {
                            None
                        } else {
                            Some(body_for_waf.as_ref())
                        },
                    )
                    .await
                }
            },
            &mut on_drop,
            &mut on_log,
            &mut on_blocked,
            &mut on_blocked_egress,
            &mut on_challenged,
            &mut elapsed_ms,
            &mut render_block,
            &mut tarpit,
        )
        .await
        {
            return Some(response.status());
        }

        mesh_invoked.fetch_add(1, Ordering::SeqCst);

        let (parts, _) = http::Request::builder()
            .method(method)
            .uri(format!("https://trial.example{path}"))
            .body(())
            .expect("fixture request")
            .into_parts();

        let _ = maybe_handle_mesh_backend(
            None,
            &target,
            "trial",
            &path,
            client_ip,
            ForwardedProtocol::Https,
            &parts,
            &body,
            &main_config,
            &None,
            &None,
            body.len() as u64,
            || {},
            || {},
        )
        .await;

        None
    }

    #[tokio::test]
    async fn malicious_get_on_mesh_site_is_blocked_without_mesh_dispatch() {
        let mesh_invoked = AtomicUsize::new(0);
        let status = edge_mesh_pipeline(
            Method::GET,
            "/search".to_string(),
            Some("id=1' OR '1'='1".to_string()),
            HeaderMap::new(),
            Arc::new(Bytes::new()),
            IpAddr::from([198, 51, 100, 10]),
            &mesh_invoked,
        )
        .await
        .expect("WAF must block before mesh");

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(
            mesh_invoked.load(Ordering::SeqCst),
            0,
            "mesh backend must not run when WAF blocks"
        );
    }

    #[tokio::test]
    async fn malicious_post_body_on_mesh_site_is_blocked_without_mesh_dispatch() {
        let mesh_invoked = AtomicUsize::new(0);
        let status = edge_mesh_pipeline(
            Method::POST,
            "/api".to_string(),
            None,
            HeaderMap::new(),
            Arc::new(Bytes::from_static(b"id=1' OR 1=1--")),
            IpAddr::from([198, 51, 100, 10]),
            &mesh_invoked,
        )
        .await
        .expect("WAF must block POST body attack before mesh");

        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(mesh_invoked.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn spoofed_forwarding_headers_stripped_and_metadata_uses_socket_peer() {
        let trusted = IpAddr::from([198, 51, 100, 42]);
        let mut builder = http::Request::builder()
            .method("GET")
            .uri("https://trial.example/");
        for (name, value) in [
            ("host", "trial.example"),
            ("x-forwarded-for", "203.0.113.9"),
            ("forwarded", "for=203.0.113.9"),
            ("x-real-ip", "203.0.113.9"),
        ] {
            builder = builder.header(name, value);
        }
        let (parts, _) = builder.body(()).unwrap().into_parts();

        let hop = mesh_hop_request_from_buffered(&parts, Bytes::new());
        for name in ["x-forwarded-for", "forwarded", "x-real-ip"] {
            assert!(
                hop.headers().get(name).is_none(),
                "{name} must not reach the mesh hop"
            );
        }

        let meta = mesh_hop_client_metadata(trusted, ForwardedProtocol::Https);
        assert_eq!(meta.client_ip, trusted);
        assert!(matches!(meta.proto, ClientProtocol::Https));
    }
}
