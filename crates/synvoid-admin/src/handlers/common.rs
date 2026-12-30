use axum::extract::FromRequestParts;
use axum::http::{request::Parts, StatusCode};
use axum_extra::{
    headers::{authorization::Bearer, Authorization},
    TypedHeader,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use utoipa::ToSchema;

pub type OptionalAuth = Option<TypedHeader<Authorization<Bearer>>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredRole {
    Admin,
    /// Named `[admin.api_tokens]` entry with `role = "read_only"` — GET-safe only.
    ReadOnly,
    Agent,
    User,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedUser {
    pub username: String,
    pub role: RequiredRole,
    /// Set when `role` is `Agent`; stable agent principal id.
    pub agent_id: Option<String>,
}

impl AuthenticatedUser {
    pub fn admin() -> Self {
        Self {
            username: "admin".to_string(),
            role: RequiredRole::Admin,
            agent_id: None,
        }
    }

    pub fn read_only_named(token_name: impl Into<String>) -> Self {
        Self {
            username: token_name.into(),
            role: RequiredRole::ReadOnly,
            agent_id: None,
        }
    }

    pub fn agent(agent_id: impl Into<String>) -> Self {
        let id = agent_id.into();
        Self {
            username: id.clone(),
            role: RequiredRole::Agent,
            agent_id: Some(id),
        }
    }

    pub fn is_privileged(&self) -> bool {
        self.role.is_admin() || self.role == RequiredRole::Agent
    }

    pub fn effective_agent_id(&self) -> Option<&str> {
        if self.role.is_admin() {
            return None;
        }
        self.agent_id.as_deref()
    }
}

impl RequiredRole {
    pub fn is_admin(&self) -> bool {
        matches!(self, RequiredRole::Admin)
    }
}

/// Authenticated principal installed by admin auth middleware.
#[derive(Debug, Clone)]
pub struct AuthUser(pub AuthenticatedUser);

impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
{
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<AuthenticatedUser>()
            .cloned()
            .map(AuthUser)
            .ok_or(StatusCode::UNAUTHORIZED)
    }
}

pub fn parse_ip(ip: &str) -> Result<IpAddr, StatusCode> {
    ip.parse().map_err(|_| StatusCode::BAD_REQUEST)
}

#[derive(Debug, Deserialize)]
pub struct PaginationQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub search: Option<String>,
}

impl PaginationQuery {
    pub fn with_defaults(&self, default_limit: usize, max_limit: usize) -> (usize, usize) {
        let limit = self.limit.unwrap_or(default_limit).min(max_limit);
        let offset = self.offset.unwrap_or(0);
        (limit, offset)
    }
}

impl Default for PaginationQuery {
    fn default() -> Self {
        Self {
            limit: Some(50),
            offset: Some(0),
            search: None,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PaginatedResponse<T> {
    pub items: Vec<T>,
    pub total: usize,
    pub has_more: bool,
}

impl<T> PaginatedResponse<T> {
    pub fn new(items: Vec<T>, total: usize, limit: usize, offset: usize) -> Self {
        Self {
            items,
            total,
            has_more: offset + limit < total,
        }
    }

    pub fn empty() -> Self {
        Self {
            items: vec![],
            total: 0,
            has_more: false,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
pub struct StatusResponse {
    pub status: String,
    pub message: String,
}

impl StatusResponse {
    pub fn success(message: impl Into<String>) -> Self {
        Self {
            status: "success".into(),
            message: message.into(),
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            status: "error".into(),
            message: message.into(),
        }
    }

    pub fn ok(message: impl Into<String>) -> Self {
        Self {
            status: "ok".into(),
            message: message.into(),
        }
    }

    pub fn hot_reload_applied(message: impl Into<String>) -> Self {
        Self {
            status: "hot_reload_applied".into(),
            message: message.into(),
        }
    }

    pub fn restart_required(message: impl Into<String>) -> Self {
        Self {
            status: "restart_required".into(),
            message: message.into(),
        }
    }

    pub fn config_rejected(message: impl Into<String>) -> Self {
        Self {
            status: "config_rejected".into(),
            message: message.into(),
        }
    }

    pub fn unsupported_in_profile(message: impl Into<String>) -> Self {
        Self {
            status: "unsupported_in_profile".into(),
            message: message.into(),
        }
    }

    pub fn partial_reload(message: impl Into<String>) -> Self {
        Self {
            status: "partial".into(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaginationLimits {
    pub default: usize,
    pub max: usize,
}

impl PaginationLimits {
    pub const fn new(default: usize, max: usize) -> Self {
        Self { default, max }
    }

    pub fn apply(&self, limit: Option<usize>, offset: Option<usize>) -> (usize, usize) {
        let limit = limit.unwrap_or(self.default).min(self.max);
        let offset = offset.unwrap_or(0);
        (limit, offset)
    }
}

pub const PAGINATION_LIMITS_DEFAULT: PaginationLimits = PaginationLimits::new(50, 500);
pub const PAGINATION_LIMITS_LARGE: PaginationLimits = PaginationLimits::new(100, 1000);
pub const PAGINATION_LIMITS_SMALL: PaginationLimits = PaginationLimits::new(20, 100);

pub const ERROR_PAGES: &[(u16, &str, &str)] = &[
    (
        400,
        "Bad Request",
        "The server could not understand the request",
    ),
    (403, "Forbidden", "Access denied by WAF policy"),
    (404, "Not Found", "The requested resource was not found"),
    (429, "Too Many Requests", "Rate limit exceeded"),
    (500, "Internal Server Error", "An unexpected error occurred"),
    (502, "Bad Gateway", "Upstream server error"),
    (
        503,
        "Service Unavailable",
        "Service temporarily unavailable",
    ),
];

#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorPage {
    pub code: u16,
    pub name: String,
    pub description: String,
    pub html_preview: Option<String>,
}

impl ErrorPage {
    pub fn from_code(code: u16) -> Option<Self> {
        ERROR_PAGES
            .iter()
            .find(|(c, _, _)| *c == code)
            .map(|(code, name, description)| Self {
                code: *code,
                name: name.to_string(),
                description: description.to_string(),
                html_preview: None,
            })
    }

    pub fn list() -> Vec<Self> {
        ERROR_PAGES
            .iter()
            .map(|(code, name, description)| Self {
                code: *code,
                name: name.to_string(),
                description: description.to_string(),
                html_preview: None,
            })
            .collect()
    }
}
