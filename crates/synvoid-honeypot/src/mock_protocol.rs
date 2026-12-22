//! Deterministic mock protocol servers for edge honeypot personas.
//! Synthetic data only — no real backends or host execution.

use std::sync::Arc;

use crate::mock_shell::MockShellSessionStore;
use crate::responses::{HoneypotContext, HoneypotResponder, HoneypotResponse, ResponseType};

const MAX_HTTP_RESPONSE_BYTES: usize = 8_192;
const MAX_REDIS_RESPONSE_BYTES: usize = 2_048;

fn http_body(req: &str) -> Vec<u8> {
    let first = req.lines().next().unwrap_or("").to_uppercase();
    let body: &[u8] = if first.starts_with("GET /WP-LOGIN.PHP") || first.contains("/WP-ADMIN") {
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 42\r\n\r\n<html><body>WordPress Login (decoy)</body></html>"
    } else if first.starts_with("GET /.ENV") || first.contains("/.GIT/") {
        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
    } else if first.starts_with("GET ") {
        b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.62 (decoy)\r\nContent-Length: 24\r\n\r\nSynVoid honeypot placeholder"
    } else if first.starts_with("POST ") {
        b"HTTP/1.1 302 Found\r\nLocation: /wp-login.php\r\nContent-Length: 0\r\n\r\n"
    } else {
        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"
    };
    body.iter().copied().take(MAX_HTTP_RESPONSE_BYTES).collect()
}

/// SSH/login decoy with bounded mock shell.
pub struct MockSshResponder {
    sessions: Arc<MockShellSessionStore>,
}

impl MockSshResponder {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(MockShellSessionStore::new()),
        }
    }

    fn respond_sync(&self, payload: &[u8], context: &HoneypotContext) -> HoneypotResponse {
        let line = String::from_utf8_lossy(payload);
        let (mut data, close) = self.sessions.with_session(
            &context.remote_ip,
            context.remote_port,
            context.local_port,
            |shell| {
                if payload.is_empty() {
                    return (shell.initial_banner(), false);
                }
                shell.handle_line(&line)
            },
        );
        data.extend_from_slice(
            &self
                .sessions
                .with_session(
                    &context.remote_ip,
                    context.remote_port,
                    context.local_port,
                    |shell| shell.prompt_suffix(),
                ),
        );
        let mut resp =
            HoneypotResponse::with_options(data, ResponseType::VulnerableApp, close, !close);
        resp.interactive_turns = !close;
        resp
    }
}

impl HoneypotResponder for MockSshResponder {
    fn name(&self) -> &str {
        "mock_ssh"
    }

    fn service_type(&self) -> &str {
        "ssh"
    }

    fn respond(&self, payload: &[u8], context: &HoneypotContext) -> HoneypotResponse {
        self.respond_sync(payload, context)
    }

    fn clone_box(&self) -> Box<dyn HoneypotResponder> {
        Box::new(Self {
            sessions: Arc::clone(&self.sessions),
        })
    }
}

/// Minimal HTTP surface: login-ish paths and static errors.
pub struct MockHttpResponder;

impl HoneypotResponder for MockHttpResponder {
    fn name(&self) -> &str {
        "mock_http"
    }

    fn service_type(&self) -> &str {
        "http"
    }

    fn respond(&self, payload: &[u8], _context: &HoneypotContext) -> HoneypotResponse {
        let req = String::from_utf8_lossy(payload);
        let data = http_body(&req);
        HoneypotResponse::with_options(data, ResponseType::Static, true, false)
    }

    fn clone_box(&self) -> Box<dyn HoneypotResponder> {
        Box::new(MockHttpResponder)
    }
}

/// MySQL handshake-shaped banner and auth failure.
pub struct MockMysqlResponder;

impl HoneypotResponder for MockMysqlResponder {
    fn name(&self) -> &str {
        "mock_mysql"
    }

    fn service_type(&self) -> &str {
        "mysql"
    }

    fn respond(&self, payload: &[u8], _context: &HoneypotContext) -> HoneypotResponse {
        let data = if payload.is_empty() {
            vec![0x0a, 0x35, 0x2e, 0x37, 0x2e, 0x34, 0x34, 0x2d, 0x64, 0x65, 0x63, 0x6f, 0x79]
        } else {
            b"ERR 1045 Access denied (decoy)\r\n".to_vec()
        };
        let mut resp = HoneypotResponse::with_options(
            data,
            ResponseType::Static,
            false,
            !payload.is_empty(),
        );
        resp.interactive_turns = !payload.is_empty();
        resp
    }

    fn clone_box(&self) -> Box<dyn HoneypotResponder> {
        Box::new(MockMysqlResponder)
    }
}

/// Subset of Redis RESP: PING, INFO, CONFIG — all synthetic.
pub struct MockRedisResponder;

impl HoneypotResponder for MockRedisResponder {
    fn name(&self) -> &str {
        "mock_redis"
    }

    fn service_type(&self) -> &str {
        "redis"
    }

    fn respond(&self, payload: &[u8], _context: &HoneypotContext) -> HoneypotResponse {
        let upper = String::from_utf8_lossy(payload).to_uppercase();
        let reply: &[u8] = if upper.trim().starts_with("PING") {
            b"+PONG\r\n"
        } else if upper.contains("INFO") {
            b"$64\r\nredis_version:7.2.0-decoy\r\nrole:master\r\nconnected_clients:1\r\n\r\n"
        } else if upper.contains("CONFIG") {
            b"-ERR Config is read-only (decoy)\r\n"
        } else if upper.contains("AUTH") {
            b"+OK\r\n"
        } else if payload.is_empty() {
            b"+OK\r\n"
        } else {
            b"-ERR unknown command (decoy)\r\n"
        };
        let data = reply
            .iter()
            .copied()
            .take(MAX_REDIS_RESPONSE_BYTES)
            .collect();
        let mut resp =
            HoneypotResponse::with_options(data, ResponseType::Static, false, true);
        resp.interactive_turns = true;
        resp
    }

    fn clone_box(&self) -> Box<dyn HoneypotResponder> {
        Box::new(MockRedisResponder)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn ctx() -> HoneypotContext {
        HoneypotContext {
            remote_ip: "203.0.113.10".to_string(),
            remote_port: 40001,
            local_port: 10022,
            service: "ssh".to_string(),
            protocol: "ssh".to_string(),
            payload: Vec::new(),
            payload_hex: String::new(),
            detected_pattern: None,
            bytes_received: 0,
            duration_ms: 0,
            connection_start: Instant::now(),
        }
    }

    #[test]
    fn mock_redis_ping() {
        let r = MockRedisResponder;
        let resp = r.respond(b"PING\r\n", &ctx());
        assert!(resp.data.starts_with(b"+PONG"));
    }
}