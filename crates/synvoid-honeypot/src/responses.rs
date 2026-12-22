use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Clone)]
pub struct HoneypotContext {
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_port: u16,
    pub service: String,
    pub protocol: String,
    pub payload: Vec<u8>,
    pub payload_hex: String,
    pub detected_pattern: Option<String>,
    pub bytes_received: u32,
    pub duration_ms: u32,
    pub connection_start: Instant,
}

impl HoneypotContext {
    pub fn from_record(record: &super::storage::HoneypotRecord) -> Self {
        Self {
            remote_ip: record.remote_ip.clone(),
            remote_port: record.remote_port,
            local_port: record.local_port,
            service: record.service.clone(),
            protocol: record.protocol.clone(),
            payload: record.payload.clone(),
            payload_hex: record.payload_hex.clone(),
            detected_pattern: record.detected_pattern.clone(),
            bytes_received: record.bytes_received,
            duration_ms: record.duration_ms,
            connection_start: Instant::now(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct HoneypotResponse {
    pub data: Vec<u8>,
    pub response_type: ResponseType,
    pub close_connection: bool,
    pub follow_up_expected: bool,
    /// When set, subsequent attacker reads invoke the responder again (mock shells).
    /// `follow_up_expected` alone only keeps the read loop open without auto-replying.
    pub interactive_turns: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResponseType {
    Static,
    Dynamic,
    AiGenerated,
    VulnerableApp,
    Error,
}

impl HoneypotResponse {
    pub fn static_response(data: Vec<u8>) -> Self {
        Self {
            data,
            response_type: ResponseType::Static,
            close_connection: false,
            follow_up_expected: false,
            interactive_turns: false,
        }
    }

    pub fn with_options(
        data: Vec<u8>,
        response_type: ResponseType,
        close_connection: bool,
        follow_up_expected: bool,
    ) -> Self {
        Self {
            data,
            response_type,
            close_connection,
            follow_up_expected,
            interactive_turns: false,
        }
    }
}

#[async_trait::async_trait]
pub trait HoneypotResponder: Send + Sync {
    fn name(&self) -> &str;

    fn service_type(&self) -> &str;

    fn respond(&self, payload: &[u8], context: &HoneypotContext) -> HoneypotResponse;

    async fn respond_async(&self, payload: &[u8], context: &HoneypotContext) -> HoneypotResponse {
        self.respond(payload, context)
    }

    fn clone_box(&self) -> Box<dyn HoneypotResponder>;
}

#[async_trait::async_trait]
pub trait AiResponder: Send + Sync {
    async fn generate_response(
        &self,
        prompt: &str,
        context: &HoneypotContext,
    ) -> Result<String, Box<dyn std::error::Error + Send + Sync>>;

    fn clone_box(&self) -> Box<dyn AiResponder>;
}

/// Protocol-aware responder used for `service = "auto"` ports.
///
/// The protocol detector still classifies the payload first; this responder
/// only supplies a protocol-appropriate body for the detected protocol, so an
/// exact port configured as `auto` has a sensible body without a fixed service
/// label. Unknown protocols return no data, which makes the listener fall back
/// to the detector banner.
pub struct DefaultResponder {
    name: String,
}

impl DefaultResponder {
    pub fn new() -> Self {
        Self {
            name: "default".to_string(),
        }
    }
}

impl Default for DefaultResponder {
    fn default() -> Self {
        Self::new()
    }
}

/// Protocol-appropriate body for the `default` responder, or empty data when
/// the detected protocol has no bounded template.
fn default_body_for_protocol(protocol: &str) -> Vec<u8> {
    match protocol {
        "ssh" => crate::ai_budget::fallback_response("ssh"),
        "http" => crate::ai_budget::fallback_response("http"),
        "mysql" => crate::ai_budget::fallback_response("mysql"),
        "redis" => crate::ai_budget::fallback_response("redis"),
        "ftp" => crate::ai_budget::fallback_response("ftp"),
        "smtp" => crate::ai_budget::fallback_response("smtp"),
        // The detector names PostgreSQL "postgres"; the budget helper uses the
        // full service name.
        "postgres" | "postgresql" => crate::ai_budget::fallback_response("postgresql"),
        "smb" => crate::ai_budget::fallback_response("smb"),
        "rdp" => crate::ai_budget::fallback_response("rdp"),
        "vnc" => crate::ai_budget::fallback_response("vnc"),
        _ => Vec::new(),
    }
}

#[async_trait::async_trait]
impl HoneypotResponder for DefaultResponder {
    fn name(&self) -> &str {
        &self.name
    }

    fn service_type(&self) -> &str {
        "auto"
    }

    fn respond(&self, _payload: &[u8], context: &HoneypotContext) -> HoneypotResponse {
        HoneypotResponse::with_options(
            default_body_for_protocol(&context.protocol),
            ResponseType::Static,
            false,
            false,
        )
    }

    fn clone_box(&self) -> Box<dyn HoneypotResponder> {
        Box::new(Self::new())
    }
}

/// Stable service keys for the built-in vulnerable-app responders. These are
/// the same set `PortManager::get_cycle_services` cycles through, and they are
/// the keys `stable_ports[].service` can name.
fn builtin_responders() -> Vec<(&'static str, std::sync::Arc<dyn HoneypotResponder>)> {
    use crate::mock_protocol::{
        MockHttpResponder, MockMysqlResponder, MockRedisResponder, MockSshResponder,
    };
    use crate::responders::{StaticResponder, VulnerableAppResponder};

    vec![
        (
            "mock_ssh",
            std::sync::Arc::new(MockSshResponder::new()),
        ),
        (
            "mock_http",
            std::sync::Arc::new(MockHttpResponder) as std::sync::Arc<dyn HoneypotResponder>,
        ),
        (
            "mock_mysql",
            std::sync::Arc::new(MockMysqlResponder) as std::sync::Arc<dyn HoneypotResponder>,
        ),
        (
            "mock_redis",
            std::sync::Arc::new(MockRedisResponder) as std::sync::Arc<dyn HoneypotResponder>,
        ),
        (
            "ssh",
            std::sync::Arc::new(VulnerableAppResponder::ubuntu_ssh()),
        ),
        (
            "http",
            std::sync::Arc::new(VulnerableAppResponder::wordpress()),
        ),
        (
            "mysql",
            std::sync::Arc::new(VulnerableAppResponder::mysql()),
        ),
        (
            "redis",
            std::sync::Arc::new(VulnerableAppResponder::redis()),
        ),
        (
            "elasticsearch",
            std::sync::Arc::new(VulnerableAppResponder::elasticsearch()),
        ),
        (
            "docker",
            std::sync::Arc::new(VulnerableAppResponder::docker_api()),
        ),
        (
            "jenkins",
            std::sync::Arc::new(VulnerableAppResponder::jenkins()),
        ),
        (
            "tomcat",
            std::sync::Arc::new(VulnerableAppResponder::tomcat()),
        ),
        (
            "static",
            std::sync::Arc::new(StaticResponder::http()) as std::sync::Arc<dyn HoneypotResponder>,
        ),
        (
            "default",
            std::sync::Arc::new(DefaultResponder::new()) as std::sync::Arc<dyn HoneypotResponder>,
        ),
    ]
}

pub struct HoneypotResponderRegistry {
    pub responders: std::collections::HashMap<String, std::sync::Arc<dyn HoneypotResponder>>,
    pub ai_responders: std::collections::HashMap<String, std::sync::Arc<dyn AiResponder>>,
}

impl HoneypotResponderRegistry {
    pub fn new() -> Self {
        Self {
            responders: std::collections::HashMap::new(),
            ai_responders: std::collections::HashMap::new(),
        }
    }

    /// A registry with the crate's built-in responder set: the vulnerable-app
    /// responders for the documented service keys, a `static` responder, and
    /// the protocol-aware `default` responder.
    pub fn with_builtin_responders() -> Self {
        let mut registry = Self::new();
        registry.ensure_builtin_responders();
        registry
    }

    /// Insert the built-in responders under any key the caller has not already
    /// provided. Explicit registrations always win.
    pub fn ensure_builtin_responders(&mut self) {
        for (name, responder) in builtin_responders() {
            self.responders.entry(name.to_string()).or_insert(responder);
        }
    }

    pub fn register(&mut self, responder: std::sync::Arc<dyn HoneypotResponder>) {
        let name = responder.name().to_string();
        self.register_named(&name, responder);
    }

    /// Register a responder under an explicit lookup key.
    ///
    /// Built-in responders carry descriptive `name()` values (for example
    /// `vulnerable_ubuntu`) that differ from the service keys used by
    /// configuration (`ssh`), so the registry needs an explicit key.
    pub fn register_named(&mut self, name: &str, responder: std::sync::Arc<dyn HoneypotResponder>) {
        self.responders.insert(name.to_string(), responder);
    }

    pub fn register_ai(&mut self, name: String, responder: std::sync::Arc<dyn AiResponder>) {
        self.ai_responders.insert(name, responder);
    }

    pub fn get(&self, name: &str) -> Option<std::sync::Arc<dyn HoneypotResponder>> {
        self.responders.get(name).cloned()
    }

    pub fn get_ai(&self, name: &str) -> Option<std::sync::Arc<dyn AiResponder>> {
        self.ai_responders.get(name).cloned()
    }

    pub fn get_or_default(&self, service: &str) -> Option<std::sync::Arc<dyn HoneypotResponder>> {
        self.responders
            .get(service)
            .or_else(|| self.responders.get("default"))
            .cloned()
    }

    pub fn list_services(&self) -> Vec<String> {
        self.responders.keys().cloned().collect()
    }
}

impl Clone for HoneypotResponderRegistry {
    fn clone(&self) -> Self {
        Self {
            responders: self.responders.clone(),
            ai_responders: self.ai_responders.clone(),
        }
    }
}

impl Default for HoneypotResponderRegistry {
    fn default() -> Self {
        Self::new()
    }
}
