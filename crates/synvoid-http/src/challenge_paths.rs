use bytes::Bytes;
use http::Response;
use http_body_util::combinators::BoxBody;
use http_body_util::BodyExt;
use http_body_util::Full;
use metrics::counter;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

use synvoid_challenge::css::{AssetRequestResult, CssAssetAction};
use synvoid_challenge::honeypot::HONEYPOT_PREFIX;
use synvoid_config::listener::canonical_authority;
use synvoid_config::MainConfig;

use crate::response_builder::{build_response_with_alt_svc, fallback_error_boxed};
use crate::response_helpers::{format_http_only_cookie, format_secure_http_only_cookie};

/// Narrow capability consumed by challenge-path dispatch.
///
/// Post-Phase 19 this trait carries only challenge rendering/verification.
/// Timed IP blocks are worker admission / control-plane authority
/// (`block_ip_with_provenance`); honeypot/CSS-trap hits deny the immediate
/// request here without pretending to write block history. See
/// `architecture/waf_ownership_convergence.md`.
pub trait ChallengePathWaf {
    fn generate_challenge_page(
        &self,
        ip: &IpAddr,
        app_path: Option<&str>,
    ) -> (String, Option<String>);

    fn css_enabled(&self) -> bool;

    fn css_session_cookie_name(&self) -> String;

    fn record_css_asset_request(
        &self,
        session_id: &str,
        asset_name: &str,
    ) -> (AssetRequestResult, CssAssetAction);

    fn css_verified_cookie_name(&self) -> String;

    fn css_window_secs(&self) -> u64;

    /// Whether the PoW mechanism is assembled in this process.
    ///
    /// Defaults keep test stubs compiling: a stub that does not implement
    /// PoW answers 404 for the PoW surface, exactly like a disabled engine.
    fn pow_enabled(&self) -> bool {
        false
    }

    /// Verify `challenge` + `nonce` against the process PoW secret.
    ///
    /// Stateless by design: the verification cookie is the only durable
    /// proof, so this must not pretend to consume a one-time token.
    fn verify_pow(&self, _challenge: &str, _nonce: &str) -> bool {
        false
    }

    /// Cookie name the generated PoW page writes its solution to.
    ///
    /// The page writes `nonce:challenge` client-side; the server route and
    /// the page must use one name or the solution is never consulted.
    fn pow_verified_cookie_name(&self) -> String {
        "waf_pow_verified".to_string()
    }

    fn pow_cookie_window_secs(&self) -> u64 {
        300
    }

    fn is_challenge_rate_limited(&self, _ip: &IpAddr) -> bool {
        false
    }

    fn record_challenge_attempt(&self, _ip: &IpAddr) {}
}

#[allow(clippy::too_many_arguments)]
pub fn maybe_handle_challenge_paths<W>(
    path: &str,
    client_ip: IpAddr,
    waf: &W,
    honeypot_ban_duration_secs: u64,
    parts: &http::request::Parts,
    body: Option<&[u8]>,
    main_config: &MainConfig,
    alt_svc: &Option<String>,
    on_log: impl FnMut(u16, bool),
) -> Option<Response<BoxBody<Bytes, Infallible>>>
where
    W: ChallengePathWaf + ?Sized,
{
    maybe_handle_challenge_paths_with_scheme(
        path,
        client_ip,
        waf,
        honeypot_ban_duration_secs,
        parts,
        body,
        main_config,
        alt_svc,
        false,
        on_log,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_handle_challenge_paths_with_scheme<W>(
    path: &str,
    client_ip: IpAddr,
    waf: &W,
    _honeypot_ban_duration_secs: u64,
    parts: &http::request::Parts,
    body: Option<&[u8]>,
    main_config: &MainConfig,
    alt_svc: &Option<String>,
    is_tls: bool,
    mut on_log: impl FnMut(u16, bool),
) -> Option<Response<BoxBody<Bytes, Infallible>>>
where
    W: ChallengePathWaf + ?Sized,
{
    if path.starts_with(HONEYPOT_PREFIX) {
        counter!("synvoid.honeypot.hit").increment(1);
        tracing::info!("HTTP honeypot accessed: {} by {}", path, client_ip);
        // Phase 19: timed blocks are worker admission / control-plane authority,
        // not WAF convenience writes. Deny the immediate request here.
        on_log(408, true);
        return Some(build_response_with_alt_svc(
            408,
            "Request timeout".to_string(),
            "text/plain",
            alt_svc,
            main_config,
        ));
    }

    if path == "/_waf_pow_verify" {
        return Some(handle_pow_verify(
            client_ip,
            waf,
            parts,
            body,
            main_config,
            alt_svc,
            is_tls,
            &mut on_log,
        ));
    }

    if let Some(asset) = pow_asset(path) {
        if !waf.pow_enabled() {
            on_log(404, true);
            return Some(build_response_with_alt_svc(
                404,
                "Not Found".to_string(),
                "text/plain",
                alt_svc,
                main_config,
            ));
        }
        return Some(match static_asset(asset.file_name) {
            Some(bytes) => {
                on_log(200, true);
                let mut response = Response::builder()
                    .status(http::StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, asset.content_type)
                    .header(http::header::CACHE_CONTROL, "no-store")
                    .body(Full::new(bytes).boxed())
                    .unwrap_or_else(|_| fallback_error_boxed());
                response.headers_mut().insert(
                    http::header::X_CONTENT_TYPE_OPTIONS,
                    http::HeaderValue::from_static("nosniff"),
                );
                response
            }
            None => {
                on_log(404, true);
                build_response_with_alt_svc(
                    404,
                    "Not Found".to_string(),
                    "text/plain",
                    alt_svc,
                    main_config,
                )
            }
        });
    }

    if path.starts_with("/_waf_css_challenge") {
        let (html, _) = waf.generate_challenge_page(&client_ip, Some(path));
        on_log(200, true);
        return Some(build_response_with_alt_svc(
            200,
            html,
            "text/html",
            alt_svc,
            main_config,
        ));
    }

    if path.starts_with("/_waf_assets") {
        let asset_name = match path.strip_prefix("/_waf_assets/rnd-") {
            Some(name) => name.strip_suffix(".png").unwrap_or(name),
            None => {
                on_log(204, true);
                let mut resp = Response::builder()
                    .status(http::StatusCode::NO_CONTENT)
                    .body(Full::new(Bytes::from_static(&[])).boxed())
                    .unwrap_or_else(|_| fallback_error_boxed());
                resp.headers_mut().insert(
                    http::header::CONNECTION,
                    http::HeaderValue::from_static("close"),
                );
                return Some(resp);
            }
        };

        if !waf.css_enabled() {
            on_log(404, true);
            return Some(build_response_with_alt_svc(
                404,
                "Not Found".to_string(),
                "text/plain",
                alt_svc,
                main_config,
            ));
        }

        let cookie_name = waf.css_session_cookie_name();
        let session_id = parts
            .headers
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|cookie_str| {
                cookie_str
                    .split(';')
                    .find(|c| c.trim().starts_with(&format!("{}=", cookie_name)))
                    .map(|c| c.trim()[cookie_name.len() + 1..].to_string())
            });

        let session_id = match session_id {
            Some(sid) => sid,
            None => {
                on_log(204, true);
                let mut resp = Response::builder()
                    .status(http::StatusCode::NO_CONTENT)
                    .body(Full::new(Bytes::from_static(&[])).boxed())
                    .unwrap_or_else(|_| fallback_error_boxed());
                resp.headers_mut().insert(
                    http::header::CONNECTION,
                    http::HeaderValue::from_static("close"),
                );
                return Some(resp);
            }
        };

        let (res, action) = waf.record_css_asset_request(&session_id, asset_name);

        if res == AssetRequestResult::InvalidAsset {
            tracing::warn!("Bot detected via CSS aspect-ratio trap: IP {}", client_ip);
            // Phase 19: no WAF block-store write here; the trap denies via the
            // redirect/drop action below while timed blocks stay with worker
            // admission / control-plane authority.
        }

        match action {
            CssAssetAction::RedirectWithCookie => {
                let verified_cookie_name = waf.css_verified_cookie_name();
                let window_secs = waf.css_window_secs();
                let cookie = format_secure_http_only_cookie(
                    &verified_cookie_name,
                    "verified",
                    window_secs,
                );
                let response = Response::builder()
                    .status(http::StatusCode::FOUND)
                    .header(http::header::LOCATION, "/")
                    .header(http::header::SET_COOKIE, cookie)
                    .body(Full::new(Bytes::from_static(&[])).boxed())
                    .unwrap_or_else(|_| fallback_error_boxed());
                return Some(response);
            }
            CssAssetAction::DropConnection => {
                let mut resp = Response::builder()
                    .status(http::StatusCode::NO_CONTENT)
                    .body(Full::new(Bytes::from_static(&[])).boxed())
                    .unwrap_or_else(|_| fallback_error_boxed());
                resp.headers_mut().insert(
                    http::header::CONNECTION,
                    http::HeaderValue::from_static("close"),
                );
                return Some(resp);
            }
        }
    }

    None
}

/// One static PoW asset the generated page may request.
struct PowAsset {
    file_name: &'static str,
    content_type: &'static str,
}

fn pow_asset(path: &str) -> Option<PowAsset> {
    let asset = match path {
        "/_waf_pow.js" => PowAsset {
            file_name: "pow.js",
            content_type: "application/javascript",
        },
        "/_waf_pow_nojs.js" => PowAsset {
            file_name: "pow_nojs.js",
            content_type: "application/javascript",
        },
        "/_waf_pow_fallback.js" => PowAsset {
            file_name: "pow_fallback.js",
            content_type: "application/javascript",
        },
        "/_waf_pow.wasm" => PowAsset {
            file_name: "pow.wasm",
            content_type: "application/wasm",
        },
        _ => return None,
    };
    Some(asset)
}

/// Largest static asset the challenge surface will serve.
const MAX_STATIC_ASSET_BYTES: u64 = 1024 * 1024;

/// Read a challenge asset from the shipped `static/` directory.
///
/// The Docker image copies `static/` to `/opt/synvoid/static`; a source
/// checkout keeps it beside the workspace manifest; and a binary started from
/// an install root sees `./static`. All three are tried once and cached. A
/// missing file is a 404, never a panic: the page already falls back when an
/// asset does not load, and `static/pow.wasm` is a build artifact that a
/// non-wasm build legitimately lacks.
fn static_asset(file_name: &'static str) -> Option<Bytes> {
    static CACHE: OnceLock<Mutex<HashMap<&'static str, Option<Bytes>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut cache = cache
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    cache
        .entry(file_name)
        .or_insert_with(|| read_static_asset(file_name))
        .clone()
}

fn read_static_asset(file_name: &str) -> Option<Bytes> {
    let candidates = [
        PathBuf::from("static"),
        PathBuf::from("/opt/synvoid/static"),
        PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../static")),
    ];
    for dir in candidates {
        let path = dir.join(file_name);
        let Ok(metadata) = std::fs::metadata(&path) else {
            continue;
        };
        if !metadata.is_file() || metadata.len() > MAX_STATIC_ASSET_BYTES {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            return Some(Bytes::from(bytes));
        }
    }
    None
}
/// The generated no-JS form is a handful of base64/digit fields.
const POW_VERIFY_BODY_LIMIT: usize = 4 * 1024;

/// Exchange a solved nonce for the verification cookie.
///
/// `verify_pow` is stateless (SHA-256 leading zeros over the server-signed
/// challenge), so this is not a one-time token: the cookie is the durable
/// proof and it expires with `pow_window_secs`.
#[allow(clippy::too_many_arguments)]
fn handle_pow_verify<W>(
    client_ip: IpAddr,
    waf: &W,
    parts: &http::request::Parts,
    body: Option<&[u8]>,
    main_config: &MainConfig,
    alt_svc: &Option<String>,
    is_tls: bool,
    on_log: &mut dyn FnMut(u16, bool),
) -> Response<BoxBody<Bytes, Infallible>>
where
    W: ChallengePathWaf + ?Sized,
{
    if !waf.pow_enabled() {
        on_log(404, true);
        return build_response_with_alt_svc(
            404,
            "Not Found".to_string(),
            "text/plain",
            alt_svc,
            main_config,
        );
    }

    if waf.is_challenge_rate_limited(&client_ip) {
        on_log(429, true);
        return build_response_with_alt_svc(
            429,
            "Too many verification attempts".to_string(),
            "text/plain",
            alt_svc,
            main_config,
        );
    }

    let Some(body) = body else {
        on_log(400, true);
        return build_response_with_alt_svc(
            400,
            "Verification form missing".to_string(),
            "text/plain",
            alt_svc,
            main_config,
        );
    };
    if body.len() > POW_VERIFY_BODY_LIMIT {
        on_log(413, true);
        return build_response_with_alt_svc(
            413,
            "Verification form too large".to_string(),
            "text/plain",
            alt_svc,
            main_config,
        );
    }

    // The page submits `c` (challenge), `d` (difficulty, re-derived from the
    // signed challenge server-side) and `n` (nonce). Aliases are accepted so
    // a renamed field cannot silently orphan the route.
    let form = std::str::from_utf8(body).unwrap_or_default();
    let challenge = form_field(form, "c").or_else(|| form_field(form, "challenge"));
    let nonce = form_field(form, "n").or_else(|| form_field(form, "nonce"));

    let (Some(challenge), Some(nonce)) = (challenge, nonce) else {
        on_log(400, true);
        return build_response_with_alt_svc(
            400,
            "Verification form missing".to_string(),
            "text/plain",
            alt_svc,
            main_config,
        );
    };

    if !waf.verify_pow(&challenge, &nonce) {
        waf.record_challenge_attempt(&client_ip);
        counter!("synvoid.waf.pow_verify_failure").increment(1);
        on_log(403, true);
        return build_response_with_alt_svc(
            403,
            "Verification failed".to_string(),
            "text/plain",
            alt_svc,
            main_config,
        );
    }

    counter!("synvoid.waf.pow_verify_success").increment(1);
    let cookie_name = waf.pow_verified_cookie_name();
    let cookie_value = format!("{}:{}", nonce, challenge);
    let cookie = format_http_only_cookie(
        &cookie_name,
        &cookie_value,
        waf.pow_cookie_window_secs(),
        is_tls,
    );
    on_log(303, true);
    Response::builder()
        .status(http::StatusCode::SEE_OTHER)
        .header(http::header::LOCATION, verify_redirect_target(parts))
        .header(http::header::SET_COOKIE, cookie)
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from_static(&[])).boxed())
        .unwrap_or_else(|_| fallback_error_boxed())
}

/// Redirect back into the site when the `Referer` is same-origin, else `/`.
///
/// Canonical authority comparison includes ports. The path is separately
/// checked to prevent browser normalization from turning it into an external
/// scheme-relative URL.
fn verify_redirect_target(parts: &http::request::Parts) -> String {
    let Some(referer) = parts
        .headers
        .get(http::header::REFERER)
        .and_then(|value| value.to_str().ok())
    else {
        return "/".to_string();
    };
    let Some(host) = parts
        .headers
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return "/".to_string();
    };
    let Some(request_authority) = canonical_authority(host) else {
        return "/".to_string();
    };
    let rest = referer
        .strip_prefix("https://")
        .or_else(|| referer.strip_prefix("http://"));
    let Some(rest) = rest else {
        return "/".to_string();
    };
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let Some(referer_authority) = canonical_authority(authority) else {
        return "/".to_string();
    };
    if request_authority != referer_authority {
        return "/".to_string();
    }
    safe_referer_path(path).unwrap_or_else(|| "/".to_string())
}

/// Accept only a root-relative path that cannot normalize into another origin.
fn safe_referer_path(path: &str) -> Option<String> {
    if path.starts_with("/")
        && !path.starts_with("//")
        && !path.starts_with("/\\")
        && !path.chars().any(char::is_control)
    {
        Some(path.to_string())
    } else {
        None
    }
}

fn form_field(form: &str, key: &str) -> Option<String> {
    for pair in form.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if name == key {
            return Some(percent_decode(value));
        }
    }
    None
}

/// Decode `%XX` escapes only.
///
/// `+` is deliberately not decoded as a space: base64 challenges contain `+`
/// and the browser form encoding percent-escapes it.
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_digit(bytes[index + 1]), hex_digit(bytes[index + 2]))
            {
                out.push(high * 16 + low);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
#[cfg(test)]
mod pow_route_tests {
    use super::*;

    struct StubWaf {
        pow: bool,
        accepted: Option<(&'static str, &'static str)>,
    }

    impl StubWaf {
        fn disabled() -> Self {
            Self {
                pow: false,
                accepted: None,
            }
        }

        fn enabled() -> Self {
            Self {
                pow: true,
                accepted: Some(("chal", "good")),
            }
        }
    }

    impl ChallengePathWaf for StubWaf {
        fn generate_challenge_page(
            &self,
            _ip: &IpAddr,
            _app_path: Option<&str>,
        ) -> (String, Option<String>) {
            (String::new(), None)
        }

        fn css_enabled(&self) -> bool {
            false
        }

        fn css_session_cookie_name(&self) -> String {
            "css_session".to_string()
        }

        fn record_css_asset_request(
            &self,
            _session_id: &str,
            _asset_name: &str,
        ) -> (AssetRequestResult, CssAssetAction) {
            (AssetRequestResult::NoSession, CssAssetAction::DropConnection)
        }

        fn css_verified_cookie_name(&self) -> String {
            "css_verified".to_string()
        }

        fn css_window_secs(&self) -> u64 {
            60
        }

        fn pow_enabled(&self) -> bool {
            self.pow
        }

        fn verify_pow(&self, challenge: &str, nonce: &str) -> bool {
            self.accepted == Some((challenge, nonce))
        }

        fn pow_verified_cookie_name(&self) -> String {
            "waf_challenge".to_string()
        }

        fn pow_cookie_window_secs(&self) -> u64 {
            120
        }
    }

    fn parts(host: &str, referer: Option<&str>) -> http::request::Parts {
        let mut builder = http::Request::builder()
            .method("POST")
            .uri("/_waf_pow_verify")
            .header(http::header::HOST, host);
        if let Some(referer) = referer {
            builder = builder.header(http::header::REFERER, referer);
        }
        builder
            .body(())
            .expect("request builds")
            .into_parts()
            .0
    }

    fn dispatch(
        waf: &StubWaf,
        path: &str,
        body: Option<&[u8]>,
        parts: &http::request::Parts,
    ) -> Option<Response<BoxBody<Bytes, Infallible>>> {
        dispatch_with_scheme(waf, path, body, parts, false)
    }

    fn dispatch_with_scheme(
        waf: &StubWaf,
        path: &str,
        body: Option<&[u8]>,
        parts: &http::request::Parts,
        is_tls: bool,
    ) -> Option<Response<BoxBody<Bytes, Infallible>>> {
        let config = MainConfig::default_config();
        maybe_handle_challenge_paths_with_scheme(
            path,
            "127.0.0.1".parse().expect("loopback"),
            waf,
            0,
            parts,
            body,
            &config,
            &None,
            is_tls,
            |_status, _handled| {},
        )
    }

    fn status(
        waf: &StubWaf,
        path: &str,
        body: Option<&[u8]>,
    ) -> u16 {
        let parts = parts("example.test", None);
        dispatch(waf, path, body, &parts)
            .expect("challenge path is handled")
            .status()
            .as_u16()
    }

    #[test]
    fn pow_assets_are_served_only_when_pow_is_enabled() {
        let disabled = StubWaf::disabled();
        for path in [
            "/_waf_pow.js",
            "/_waf_pow_nojs.js",
            "/_waf_pow_fallback.js",
            "/_waf_pow.wasm",
            "/_waf_pow_verify",
        ] {
            assert_eq!(
                status(&disabled, path, Some(b"c=x&n=y")),
                404,
                "{path} must 404 when the PoW engine is not assembled"
            );
        }

        let enabled = StubWaf::enabled();
        let parts = parts("example.test", None);
        let js = dispatch(&enabled, "/_waf_pow.js", None, &parts).expect("asset is handled");
        assert_eq!(js.status().as_u16(), 200);
        assert_eq!(
            js.headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/javascript")
        );
        assert_eq!(
            js.headers()
                .get(http::header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|value| value.to_str().ok()),
            Some("nosniff")
        );

        // `static/pow.wasm` is a build artifact: present or 404, never 500.
        let wasm = status(&enabled, "/_waf_pow.wasm", None);
        assert!(wasm == 200 || wasm == 404, "unexpected wasm status {wasm}");
    }

    #[test]
    fn pow_redirect_rejects_protocol_relative_and_backslash_paths() {
        for referer in [
            "https://example.test//evil",
            "https://example.test/\\evil",
            "https://evil.test/landing",
            "https://example.test:8443/landing",
        ] {
            let parts = parts("example.test", Some(referer));
            assert_eq!(verify_redirect_target(&parts), "/", "{referer}");
        }

        let with_port = parts("site:8443", Some("https://SITE:8443/landing"));
        assert_eq!(verify_redirect_target(&with_port), "/landing");
        assert_eq!(safe_referer_path("https://evil.test/landing"), None);
    }

    #[test]
    fn pow_redirect_keeps_a_normal_same_origin_path() {
        let parts = parts("example.test", Some("https://example.test/landing?x=1"));
        assert_eq!(verify_redirect_target(&parts), "/landing?x=1");
    }

    #[test]
    fn pow_redirect_rejects_control_characters() {
        assert_eq!(safe_referer_path("/landing\nnext"), None);
        assert_eq!(safe_referer_path("/landing\u{7f}next"), None);
    }

    #[test]
    fn challenge_round_trip_over_plaintext_sets_a_readable_cookie() {
        let waf = StubWaf::enabled();
        let parts = parts("example.test", Some("http://example.test/landing"));
        let response = dispatch_with_scheme(
            &waf,
            "/_waf_pow_verify",
            Some(b"c=chal&n=good"),
            &parts,
            false,
        )
        .expect("challenge verify is handled");
        assert_eq!(response.status().as_u16(), 303);
        let cookie = response
            .headers()
            .get(http::header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .expect("verified cookie is set");
        assert!(cookie.starts_with("waf_challenge=good:chal;"), "{cookie}");
        assert!(
            !cookie.contains("Secure"),
            "plaintext cookie must be readable: {cookie}"
        );
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(cookie.contains("SameSite=Strict"), "{cookie}");
    }

    #[test]
    fn pow_verify_route_rejects_a_bad_nonce_and_sets_a_cookie_on_success() {
        let waf = StubWaf::enabled();
        let parts = parts("example.test", Some("https://example.test/landing"));

        let bad = dispatch(&waf, "/_waf_pow_verify", Some(b"c=chal&n=bad"), &parts)
            .expect("route is handled");
        assert_eq!(bad.status().as_u16(), 403);

        let good = dispatch(&waf, "/_waf_pow_verify", Some(b"c=chal&n=good"), &parts)
            .expect("route is handled");
        assert_eq!(good.status().as_u16(), 303);
        assert_eq!(
            good.headers()
                .get(http::header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("/landing")
        );
        let cookie = good
            .headers()
            .get(http::header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .expect("a verified cookie is set");
        assert!(cookie.starts_with("waf_challenge=good:chal;"), "{cookie}");
        assert!(cookie.contains("HttpOnly"), "{cookie}");
        assert!(cookie.contains("SameSite=Strict"), "{cookie}");
        assert!(cookie.contains("max-age=120"), "{cookie}");
    }

    #[test]
    fn pow_verify_redirects_off_site_to_the_root() {
        let waf = StubWaf::enabled();
        let parts = parts("example.test", Some("https://attacker.test/phish"));
        let response = dispatch(&waf, "/_waf_pow_verify", Some(b"c=chal&n=good"), &parts)
            .expect("route is handled");
        assert_eq!(
            response
                .headers()
                .get(http::header::LOCATION)
                .and_then(|value| value.to_str().ok()),
            Some("/")
        );
    }

    #[test]
    fn pow_verify_rejects_a_missing_or_oversized_form() {
        let waf = StubWaf::enabled();
        let parts = parts("example.test", None);
        assert_eq!(status(&waf, "/_waf_pow_verify", None), 400);
        assert_eq!(status(&waf, "/_waf_pow_verify", Some(b"c=chal")), 400);

        let oversized = vec![b'a'; POW_VERIFY_BODY_LIMIT + 1];
        assert_eq!(status(&waf, "/_waf_pow_verify", Some(&oversized)), 413);
        // `dispatch` keeps `parts` alive for the borrow above.
        let _ = &parts;
    }

    #[test]
    fn percent_encoded_form_fields_are_decoded_without_plus_folding() {
        // Base64 challenges contain `+`, which a browser escapes as %2B.
        assert_eq!(percent_decode("a%2Bb%2Fc%3D"), "a+b/c=");
        assert_eq!(percent_decode("a+b"), "a+b");
        assert_eq!(form_field("c=x%2By&n=7", "c"), Some("x+y".to_string()));
    }
}