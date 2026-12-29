//! Minimal stdio MCP server for SynVoid `/api/agent/*` tools.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::sync::Arc;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

#[derive(Clone)]
struct Config {
    admin_base: String,
    bearer: String,
}

fn env_config() -> Config {
    let admin_base =
        std::env::var("SYNVOID_ADMIN_URL").unwrap_or_else(|_| "http://127.0.0.1:8081".to_string());
    let bearer = std::env::var("SYNVOID_AGENT_TOKEN")
        .or_else(|_| std::env::var("SYNVOID_ADMIN_TOKEN"))
        .expect("SYNVOID_AGENT_TOKEN or SYNVOID_ADMIN_TOKEN must be set");
    Config {
        admin_base: admin_base.trim_end_matches('/').to_string(),
        bearer,
    }
}

fn agent_get(cfg: &Config, path: &str) -> Result<Value, String> {
    let url = format!("{}{}", cfg.admin_base, path);
    ureq::get(&url)
        .set("Authorization", &format!("Bearer {}", cfg.bearer))
        .call()
        .map_err(|e| e.to_string())?
        .into_json()
        .map_err(|e| e.to_string())
}

fn agent_json(
    cfg: &Config,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<(u16, Value), String> {
    let url = format!("{}{}", cfg.admin_base, path);
    let mut req = match method {
        "POST" => ureq::post(&url),
        "PUT" => ureq::put(&url),
        "DELETE" => ureq::delete(&url),
        _ => return Err("unsupported method".into()),
    };
    req = req.set("Authorization", &format!("Bearer {}", cfg.bearer));
    if let Some(body) = body {
        req = req.set("Content-Type", "application/json");
        let resp = req.send_json(body).map_err(|e| e.to_string())?;
        let status = resp.status();
        let text = resp.into_string().unwrap_or_default();
        let val: Value = if text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        Ok((status, val))
    } else {
        let resp = req.call().map_err(|e| e.to_string())?;
        let status = resp.status();
        let text = resp.into_string().unwrap_or_default();
        let val: Value = if text.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };
        Ok((status, val))
    }
}

fn list_tools() -> Value {
    json!({
        "tools": [
            {"name": "list_agent_sites", "description": "List sites visible to the agent credential", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "get_agent_site", "description": "Get one owned site by id", "inputSchema": {"type": "object", "properties": {"site_id": {"type": "string"}}, "required": ["site_id"]}},
            {"name": "create_agent_site", "description": "Create a proxy site on the upstream allowlist", "inputSchema": {"type": "object", "properties": {"domains": {"type": "array", "items": {"type": "string"}}, "default_upstream": {"type": "string"}}, "required": ["domains", "default_upstream"]}},
            {"name": "update_agent_site", "description": "Replace site config for an owned site", "inputSchema": {"type": "object", "properties": {"site_id": {"type": "string"}, "config": {"type": "object"}}, "required": ["site_id", "config"]}},
            {"name": "delete_agent_site", "description": "Delete an owned site", "inputSchema": {"type": "object", "properties": {"site_id": {"type": "string"}}, "required": ["site_id"]}},
            {"name": "get_agent_site_stats", "description": "Per-site traffic stats for owned sites", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "apply_agent_data_plane", "description": "Re-publish in-memory owned site config to the worker router (no full config reload)", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "check_agent_site_upstream", "description": "TCP reachability check for an owned site's default upstream", "inputSchema": {"type": "object", "properties": {"site_id": {"type": "string"}}, "required": ["site_id"]}},
        ]
    })
}

fn call_tool(cfg: &Config, name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "list_agent_sites" => agent_get(cfg, "/api/agent/sites"),
        "get_agent_site" => {
            let site_id = args
                .get("site_id")
                .and_then(|v| v.as_str())
                .ok_or("site_id required")?;
            agent_get(cfg, &format!("/api/agent/sites/{site_id}"))
        }
        "create_agent_site" => {
            let body = json!({
                "domains": args.get("domains").cloned().ok_or("domains required")?,
                "default_upstream": args.get("default_upstream").and_then(|v| v.as_str()).ok_or("default_upstream required")?,
            });
            let (status, val) = agent_json(cfg, "POST", "/api/agent/sites", Some(body))?;
            if status >= 400 {
                return Err(format!("HTTP {status}: {val}"));
            }
            Ok(val)
        }
        "update_agent_site" => {
            let site_id = args
                .get("site_id")
                .and_then(|v| v.as_str())
                .ok_or("site_id required")?;
            let config = args.get("config").cloned().ok_or("config required")?;
            let body = json!({ "config": config });
            let (status, val) = agent_json(
                cfg,
                "PUT",
                &format!("/api/agent/sites/{site_id}"),
                Some(body),
            )?;
            if status >= 400 {
                return Err(format!("HTTP {status}: {val}"));
            }
            Ok(val)
        }
        "delete_agent_site" => {
            let site_id = args
                .get("site_id")
                .and_then(|v| v.as_str())
                .ok_or("site_id required")?;
            let (status, val) =
                agent_json(cfg, "DELETE", &format!("/api/agent/sites/{site_id}"), None)?;
            if status >= 400 {
                return Err(format!("HTTP {status}: {val}"));
            }
            Ok(val)
        }
        "get_agent_site_stats" => agent_get(cfg, "/api/agent/stats/sites"),
        "apply_agent_data_plane" => {
            let (status, val) = agent_json(cfg, "POST", "/api/agent/apply", None)?;
            if status >= 400 {
                return Err(format!("HTTP {status}: {val}"));
            }
            Ok(val)
        }
        "check_agent_site_upstream" => {
            let site_id = args
                .get("site_id")
                .and_then(|v| v.as_str())
                .ok_or("site_id required")?;
            let (status, val) = agent_json(
                cfg,
                "POST",
                &format!("/api/agent/sites/{site_id}/check-upstream"),
                None,
            )?;
            if status >= 400 {
                return Err(format!("HTTP {status}: {val}"));
            }
            Ok(val)
        }
        other => Err(format!("unknown tool: {other}")),
    }
}

fn handle_request(cfg: &Arc<Config>, req: JsonRpcRequest) -> JsonRpcResponse {
    let id = req.id.unwrap_or(Value::Null);
    if req.jsonrpc != "2.0" {
        return JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32600,
                message: "invalid jsonrpc version".into(),
            }),
        };
    }
    match req.method.as_str() {
        "initialize" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "synvoid-agent-mcp", "version": env!("CARGO_PKG_VERSION") }
            })),
            error: None,
        },
        "notifications/initialized" | "initialized" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(list_tools()),
            error: None,
        },
        "tools/call" => {
            let name = req
                .params
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = req.params.get("arguments").cloned().unwrap_or(Value::Null);
            match call_tool(cfg, name, &args) {
                Ok(value) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&value).unwrap_or_default() }]
                    })),
                    error: None,
                },
                Err(message) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{ "type": "text", "text": message.clone() }],
                        "isError": true
                    })),
                    error: None,
                },
            }
        }
        _ => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("method not found: {}", req.method),
            }),
        },
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(io::stderr)
        .init();

    let cfg = Arc::new(env_config());
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: e.to_string(),
                    }),
                };
                let _ = writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap());
                let _ = stdout.flush();
                continue;
            }
        };
        let is_notification = req.id.is_none();
        let resp = handle_request(&cfg, req);
        if is_notification {
            continue;
        }
        let _ = writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap());
        let _ = stdout.flush();
    }
}
