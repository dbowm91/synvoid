/// Let's Encrypt HTTP-01 challenge path (RFC 8555).
pub const ACME_HTTP01_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

pub trait AcmeHttp01Challenge: Send + Sync {
    /// Key authorization body for `path`, if this process is serving that challenge.
    fn acme_http01_response(&self, path: &str) -> Option<String>;
}

pub fn is_acme_well_known_challenge_path(path: &str) -> bool {
    path.starts_with(ACME_HTTP01_CHALLENGE_PREFIX)
}

pub fn parse_acme_http01_token(path: &str) -> Option<&str> {
    let token = path.strip_prefix(ACME_HTTP01_CHALLENGE_PREFIX)?;
    if token.is_empty() || token.contains('/') {
        return None;
    }
    Some(token)
}
