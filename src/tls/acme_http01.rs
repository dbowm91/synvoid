use std::sync::Arc;

use synvoid_http::AcmeHttp01Challenge;

use crate::tls::AcmeManager;

pub struct AcmeManagerHttp01(pub Arc<AcmeManager>);

impl AcmeHttp01Challenge for AcmeManagerHttp01 {
    fn acme_http01_response(&self, path: &str) -> Option<String> {
        self.0.handle_http_challenge(path)
    }
}
