//! Corrective phase 02 (finding C3): every TLS client-auth surface that
//! `docs/CONFIGURATION.md` documents is one the schema actually accepts.
//!
//! The finding was a documented listener-level table that cannot exist:
//! `[[http.listeners]]` declares `tls` as a `bool`, so `tls.client_auth = { ... }`
//! is a type error, and `tenant_config_plan` never emits a listener tier. This
//! suite reads the shipped document rather than a copy of it, so the doc cannot
//! drift back to an unparseable example without failing here.

use synvoid_config::site::SiteConfig;

const MTLS_HEADING: &str = "### TLS Client Authentication (mTLS)";
const LISTENER_TABLE: &str = "[[http.listeners]]";

/// The smallest document `MainConfig::from_toml_str` accepts, so a documented
/// fragment can be exercised as part of a real boot configuration.
const MINIMAL_MAIN: &str = r#"
[server]
host = "127.0.0.1"
port = 8080

[fallback]
mode = "return_404"

[admin]
enabled = false
port = 8081
token = "fixture-only-low-entropy-value-0000000000"

[logging]
level = "info"

[metrics]
enabled = false
port = 9090

[defaults]
"#;

/// The smallest site document, wrapping a documented TLS fragment.
fn site_document(block: &str) -> String {
    format!(
        "[site]\ndomains = [\"internal.example.com\"]\n\
         [site.upstream]\ndefault = \"http://127.0.0.1:9\"\n{block}"
    )
}

fn docs() -> String {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/CONFIGURATION.md");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

/// The mTLS section, from its heading to the next `###` heading.
fn mtls_section() -> String {
    let doc = docs();
    let start = doc
        .find(MTLS_HEADING)
        .expect("the mTLS section must be documented");
    let rest = &doc[start..];
    let end = rest[MTLS_HEADING.len()..]
        .find("\n### ")
        .map(|offset| MTLS_HEADING.len() + offset)
        .unwrap_or(rest.len());
    rest[..end].to_string()
}

/// Every fenced block, without the fence lines.
fn fenced_blocks(text: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            match current.take() {
                Some(block) => blocks.push(block),
                None => current = Some(String::new()),
            }
            continue;
        }
        if let Some(block) = current.as_mut() {
            block.push_str(line);
            block.push('\n');
        }
    }
    blocks
}

#[test]
fn documented_listener_client_auth_example_is_gone_or_parses() {
    let section = mtls_section();
    for block in fenced_blocks(&section) {
        let names_a_listener = block.contains(LISTENER_TABLE);
        let configures_client_auth = block.contains("client_auth");
        assert!(
            !(names_a_listener && configures_client_auth),
            "a documented [[http.listeners]] block must not configure client auth: the \
             listener schema declares tls as a bool and no listener tier is ever \
             populated. Offending block:\n{block}"
        );
    }
    assert!(
        section.contains("not expressible yet"),
        "the docs must state that listener-level TLS client-auth policy cannot be \
         expressed yet"
    );
}

#[test]
fn the_documented_site_client_auth_block_parses_and_is_enforced() {
    let section = mtls_section();
    let block = fenced_blocks(&section)
        .into_iter()
        .find(|block| block.contains("[tls.client_auth]") && block.contains("enabled = true"))
        .expect("the per-site override must be documented");
    let site = SiteConfig::from_toml_str(&site_document(&block))
        .expect("the documented site block must parse");
    assert!(
        site.tls.client_auth.enabled,
        "the documented block must enable client auth"
    );
    assert!(
        site.tls.client_auth.require,
        "the documented block must require a certificate"
    );
}

#[test]
fn the_root_of_the_site_file_is_the_only_spelling_that_takes_effect() {
    // What the docs must not recommend: `[site]` ignores unknown keys, so the
    // nested spelling parses and silently leaves the site on the global policy.
    let ignored = SiteConfig::from_toml_str(&site_document(concat!(
        "[site.tls.client_auth]\n",
        "enabled = true\n",
        "ca_cert_path = \"/etc/synvoid/tenant-ca.pem\"\n",
    )))
    .expect("the nested spelling parses");
    assert!(
        !ignored.tls.client_auth.enabled,
        "a [site.tls.client_auth] spelling must not be reported as taking effect"
    );
    let documented = docs();
    assert!(
        documented.contains("beside `[logging]` and `[blocked]`"),
        "the docs must say where the table actually sits"
    );
}

#[test]
fn the_documented_process_wide_client_auth_block_parses() {
    let section = mtls_section();
    let block = fenced_blocks(&section)
        .into_iter()
        .find(|block| block.contains("[tls.client_auth]") && block.contains("enabled = false"))
        .expect("the process-wide block must be documented");
    let document = format!("{MINIMAL_MAIN}\n{block}\n");
    let parsed = synvoid_config::MainConfig::from_toml_str(&document)
        .unwrap_or_else(|error| panic!("the documented main.toml block must parse: {error}"));
    assert_eq!(
        parsed.tls.client_auth.ca_cert_path.as_deref(),
        Some("/etc/synvoid/certs/ca.crt"),
        "the documented key must bind to the real tls.client_auth field"
    );
    assert!(
        parsed.tls.client_auth.require,
        "the documented require = true must bind"
    );
}
