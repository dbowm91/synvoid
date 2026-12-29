//! Request routing and domain resolution.
//!
//! Maps incoming requests to site configurations based on the `ListenerId`
//! that accepted them and the `Host` header, supporting exact domain
//! matching, suffix/wildcard matching, and per-listener default sites.
//! Sites are candidate virtual hosts; they never own sockets. Resolves
//! backend targets (upstream pools, FastCGI, static files, QUIC tunnels) and
//! integrates with the static file handler and minifier.

use std::any::Any;
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub use synvoid_config::listener::WildcardKind;
use synvoid_config::listener::{canonical_domain_keys, canonical_host_name};
use synvoid_config::site::BackendConfig;
use synvoid_config::site::PhpLocationConfig;
use synvoid_config::theme::ThemeConfig;
use synvoid_config::{MainConfig, SiteConfig};
#[cfg(feature = "mesh")]
use synvoid_config::{MeshCompressionConfig, MeshImageProtectionConfig, MeshMinificationConfig};
use synvoid_platform::fs::PlatformPaths;
use synvoid_static_files::{
    client::{AsyncMinifierClient, MinifierClient},
    minifier::MinifierCache,
    StaticFileHandler,
};

use crate::location_matcher::LocationMatcher;

/// Canonical domain keys one site claims (Phase 02 §B).
#[derive(Debug, Clone, Default)]
struct SiteDomainKeys {
    /// Exact keys, `www.`-expanded so apex and `www` stay equivalent.
    exact: Vec<Arc<str>>,
    /// Wildcard suffix keys with their kind.
    wildcards: Vec<(Arc<str>, WildcardKind)>,
}

#[derive(Clone)]
pub struct ListenerRoutingTable {
    exact: HashMap<Arc<str>, Arc<SiteConfig>>,
    wildcard: HashMap<Arc<str>, (Arc<SiteConfig>, WildcardKind)>,
    default_site: Option<Arc<SiteConfig>>,
}

#[derive(Clone)]
pub struct Router {
    domain_map: HashMap<Arc<str>, Arc<SiteConfig>>,
    wildcard_domains: HashMap<Arc<str>, (Arc<SiteConfig>, WildcardKind)>,
    fallback_mode: String,
    fallback_upstream: Option<String>,
    static_handlers: HashMap<String, Arc<StaticFileHandler>>,
    async_minifier_client: Option<AsyncMinifierClient>,
    plugin_manager: Option<Arc<dyn Any + Send + Sync>>,
    site_domains: HashMap<String, SiteDomainKeys>,
    location_matchers: HashMap<String, LocationMatcher>,
    listener_tables: HashMap<String, ListenerRoutingTable>,
    /// Routing generation: incremented every time the tables are rebuilt so a
    /// per-connection memo cannot serve a target from a previous table.
    epoch: u64,
}

/// Tables built once from the site set; the router and its reload path share
/// the same construction.
struct SiteIndex {
    domain_map: HashMap<Arc<str>, Arc<SiteConfig>>,
    wildcard_domains: HashMap<Arc<str>, (Arc<SiteConfig>, WildcardKind)>,
    site_domains: HashMap<String, SiteDomainKeys>,
    static_handlers: HashMap<String, Arc<StaticFileHandler>>,
    site_map: HashMap<String, Arc<SiteConfig>>,
}

#[derive(Debug, Clone)]
pub enum BackendType {
    Upstream,
    FastCgi,
    Php,
    Cgi,
    AxumDynamic,
    AppServer,
    Static,
    QuicTunnel,
    Serverless,
    Mesh,
    Spin,
}

#[derive(Clone)]
pub struct RouteTarget {
    pub site_id: Arc<str>,
    pub upstream: Arc<str>,
    pub site_config: Arc<SiteConfig>,
    pub static_handler: Option<Arc<StaticFileHandler>>,
    pub backend_type: BackendType,
    pub backend_socket: Option<Arc<str>>,
    pub backend_plugin: Option<Arc<str>>,
    pub tunnel_peer: Option<Arc<str>>,
    pub tunnel_port: Option<u16>,
    pub serverless_function: Option<Arc<str>>,
    pub php_location_config: Option<PhpLocationConfig>,
    pub spin_app_name: Option<Arc<str>>,
}

impl std::fmt::Debug for RouteTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteTarget")
            .field("site_id", &self.site_id)
            .field("upstream", &self.upstream)
            .field("backend_type", &self.backend_type)
            .field("tunnel_peer", &self.tunnel_peer)
            .field("tunnel_port", &self.tunnel_port)
            .finish_non_exhaustive()
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum RouteResult {
    Found(RouteTarget),
    NotFound(String),
    Error(String),
}

impl std::fmt::Debug for RouteResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Found(target) => f.debug_tuple("Found").field(target).finish(),
            Self::NotFound(message) => f.debug_tuple("NotFound").field(message).finish(),
            Self::Error(message) => f.debug_tuple("Error").field(message).finish(),
        }
    }
}

/// Process-wide routing generation counter.
///
/// A monotonic sequence, not a per-instance value, so a memo captured under a
/// replaced `Router` is invalid against its successor too.
static ROUTER_EPOCH: AtomicU64 = AtomicU64::new(0);

fn next_epoch() -> u64 {
    ROUTER_EPOCH.fetch_add(1, Ordering::Relaxed) + 1
}

impl Router {
    pub fn new(main_config: &MainConfig, sites: HashMap<String, SiteConfig>) -> Self {
        let sites_clone = sites.clone();
        let sites_for_listeners = sites.clone();
        let cpu_worker_socket = Self::resolve_cpu_worker_socket(main_config);
        let minifier_client = MinifierClient::new(cpu_worker_socket.clone());
        let async_minifier_client = AsyncMinifierClient::new(cpu_worker_socket);
        let default_theme_config = ThemeConfig::from(main_config.defaults.theme.clone());

        Self::build_from_sites(
            main_config,
            sites,
            sites_clone,
            sites_for_listeners,
            &minifier_client,
            &async_minifier_client,
            &default_theme_config,
            None,
        )
    }

    /// Replace routing tables from a site snapshot without reconnecting CPU
    /// minifier workers or recreating plugin handles already bound on `reuse`.
    pub fn rebuild_from_sites(
        main_config: &MainConfig,
        sites: HashMap<String, SiteConfig>,
        reuse: &Router,
    ) -> Self {
        let sites_clone = sites.clone();
        let sites_for_listeners = sites.clone();
        let default_theme_config = ThemeConfig::from(main_config.defaults.theme.clone());
        let cpu_worker_socket = Self::resolve_cpu_worker_socket(main_config);
        let minifier_client = MinifierClient::new(cpu_worker_socket.clone());
        let async_minifier_client = reuse
            .async_minifier_client
            .clone()
            .unwrap_or_else(|| AsyncMinifierClient::new(cpu_worker_socket));

        Self::build_from_sites(
            main_config,
            sites,
            sites_clone,
            sites_for_listeners,
            &minifier_client,
            &async_minifier_client,
            &default_theme_config,
            reuse.plugin_manager.clone(),
        )
    }

    fn build_from_sites(
        main_config: &MainConfig,
        sites: HashMap<String, SiteConfig>,
        sites_clone: HashMap<String, SiteConfig>,
        sites_for_listeners: HashMap<String, SiteConfig>,
        minifier_client: &MinifierClient,
        async_minifier_client: &AsyncMinifierClient,
        default_theme_config: &ThemeConfig,
        plugin_manager: Option<Arc<dyn Any + Send + Sync>>,
    ) -> Self {
        let location_matchers = Self::build_location_matchers(&sites_clone);

        let index = Self::build_all_maps(
            sites,
            minifier_client,
            async_minifier_client,
            default_theme_config,
        );

        let listener_tables =
            Self::build_listener_tables(main_config, &sites_for_listeners, &index.site_map);

        Router {
            domain_map: index.domain_map,
            wildcard_domains: index.wildcard_domains,
            fallback_mode: main_config.fallback.mode.clone(),
            fallback_upstream: main_config.fallback.upstream.clone(),
            static_handlers: index.static_handlers,
            async_minifier_client: Some(async_minifier_client.clone()),
            plugin_manager,
            site_domains: index.site_domains,
            location_matchers,
            listener_tables,
            epoch: next_epoch(),
        }
    }

    /// Current routing generation.
    ///
    /// A per-connection route memo stores this value with its target; an
    /// epoch change (rebuild or reload) invalidates the memo.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn build_listener_tables(
        main_config: &MainConfig,
        sites: &HashMap<String, SiteConfig>,
        site_map: &HashMap<String, Arc<SiteConfig>>,
    ) -> HashMap<String, ListenerRoutingTable> {
        let plans = match synvoid_config::normalize_http_listeners(main_config, sites) {
            Ok(plans) => plans,
            Err(error) => {
                tracing::error!(
                    field = %error.field,
                    "Cannot build listener routing tables: {}",
                    error.message
                );
                return HashMap::new();
            }
        };

        let mut tables = HashMap::new();
        for plan in plans {
            let mut exact = HashMap::new();
            let mut wildcard = HashMap::new();
            for site_id in &plan.site_ids {
                let Some(site) = site_map.get(site_id) else {
                    continue;
                };
                Self::insert_site_keys(site, &mut exact, &mut wildcard);
            }
            let default_site = plan
                .default_site
                .as_ref()
                .and_then(|site_id| site_map.get(site_id).cloned());
            tables.insert(
                plan.id.as_str().to_string(),
                ListenerRoutingTable {
                    exact,
                    wildcard,
                    default_site,
                },
            );
        }
        tables
    }

    #[inline]
    fn resolve_cpu_worker_socket(main_config: &MainConfig) -> PathBuf {
        main_config
            .static_config
            .as_ref()
            .and_then(|c| c.minified_base_dir.clone())
            .map(|base| {
                let mut path = PathBuf::from(base);
                path.pop();
                path.join("synvoid-static-worker.sock")
            })
            .unwrap_or_else(|| PlatformPaths::new().cpu_worker_socket_path())
    }

    fn build_all_maps(
        sites: HashMap<String, SiteConfig>,
        minifier_client: &MinifierClient,
        async_minifier_client: &AsyncMinifierClient,
        default_theme_config: &ThemeConfig,
    ) -> SiteIndex {
        let mut index = SiteIndex {
            domain_map: HashMap::new(),
            wildcard_domains: HashMap::new(),
            site_domains: HashMap::new(),
            static_handlers: HashMap::new(),
            site_map: HashMap::new(),
        };

        for (_site_id, config) in sites {
            let config_arc = Arc::new(config);
            let site_id = config_arc.site_id();

            index.site_map.insert(site_id.clone(), config_arc.clone());

            let keys = Self::insert_site_keys(
                &config_arc,
                &mut index.domain_map,
                &mut index.wildcard_domains,
            );
            index.site_domains.insert(site_id, keys);

            if config_arc.r#static.enabled.unwrap_or(false) {
                Self::initialize_static_handler(
                    &config_arc,
                    Some(minifier_client),
                    Some(async_minifier_client),
                    default_theme_config,
                    &mut index.static_handlers,
                );
            }
        }

        index
    }

    /// Canonical keys for one site, `Arc`-backed for the lookup tables.
    ///
    /// The rules live in `synvoid_config::listener` so build-time registration
    /// and config validation cannot drift (Phase 02 §B).
    fn canonical_site_domains(site: &SiteConfig) -> SiteDomainKeys {
        let keys = canonical_domain_keys(&site.site.domains);
        SiteDomainKeys {
            exact: keys
                .exact
                .iter()
                .map(|key| Arc::from(key.as_str()))
                .collect(),
            wildcards: keys
                .wildcards
                .iter()
                .map(|(suffix, kind)| (Arc::from(suffix.as_str()), *kind))
                .collect(),
        }
    }

    /// Register one site's canonical keys and return them (Phase 02 §B).
    ///
    /// A duplicate key is a config error caught by validation; here the first
    /// site keeps it so a router built from an unvalidated config still routes
    /// deterministically instead of depending on map insertion order.
    fn insert_site_keys(
        site: &Arc<SiteConfig>,
        exact: &mut HashMap<Arc<str>, Arc<SiteConfig>>,
        wildcard: &mut HashMap<Arc<str>, (Arc<SiteConfig>, WildcardKind)>,
    ) -> SiteDomainKeys {
        let keys = Self::canonical_site_domains(site);
        let owner = site.site_id();

        for key in &keys.exact {
            match exact.entry(key.clone()) {
                Entry::Occupied(existing) => {
                    if existing.get().site_id() != owner {
                        Self::warn_duplicate_key(existing.get(), site, key);
                    }
                }
                Entry::Vacant(slot) => {
                    slot.insert(site.clone());
                }
            }
        }

        for (suffix, kind) in &keys.wildcards {
            match wildcard.entry(suffix.clone()) {
                Entry::Occupied(existing) => {
                    let claimed = &existing.get().0;
                    if claimed.site_id() != owner {
                        Self::warn_duplicate_key(claimed, site, suffix);
                    }
                }
                Entry::Vacant(slot) => {
                    slot.insert((site.clone(), *kind));
                }
            }
        }

        keys
    }

    fn warn_duplicate_key(existing: &Arc<SiteConfig>, challenger: &Arc<SiteConfig>, key: &str) {
        tracing::warn!(
            key = %key,
            claimed_by = %challenger.site_id(),
            already_claimed_by = %existing.site_id(),
            "Two sites claim one canonical vhost key; the first keeps it (config validation rejects this)"
        );
    }

    fn initialize_static_handler(
        config_arc: &Arc<SiteConfig>,
        minifier_client: Option<&MinifierClient>,
        async_minifier_client: Option<&AsyncMinifierClient>,
        default_theme_config: &ThemeConfig,
        static_handlers: &mut HashMap<String, Arc<StaticFileHandler>>,
    ) {
        let site_id = config_arc.site_id();
        let minifier_cache = if config_arc.r#static.enable_minification.unwrap_or(true) {
            let min_config = MinifierCache::config_from_site(&site_id, &config_arc.r#static);
            Some(Arc::new(MinifierCache::new(min_config)))
        } else {
            None
        };

        let client = if config_arc.r#static.enable_minification.unwrap_or(true) {
            minifier_client.cloned()
        } else {
            None
        };

        let async_client = if config_arc.r#static.enable_minification.unwrap_or(true) {
            async_minifier_client.cloned()
        } else {
            None
        };

        let theme_config = config_arc
            .r#static
            .theme
            .as_ref()
            .map(|t| t.to_theme_config(default_theme_config))
            .unwrap_or_else(|| default_theme_config.clone());

        match StaticFileHandler::new_with_minifier(
            config_arc.r#static.clone(),
            site_id.clone(),
            minifier_cache,
            client,
            async_client,
            None,
            None,
            None,
            theme_config,
        ) {
            Ok(handler) => {
                if handler.is_enabled() {
                    static_handlers.insert(site_id, Arc::new(handler));
                }
            }
            Err(e) => {
                tracing::warn!(
                    "Failed to create static handler for site {}: {}",
                    site_id,
                    e
                );
            }
        }
    }

    fn build_location_matchers(
        sites: &HashMap<String, SiteConfig>,
    ) -> HashMap<String, LocationMatcher> {
        let mut location_matchers = HashMap::new();
        for (site_id, config) in sites {
            if !config.proxy.locations.is_empty() {
                let patterns: Vec<String> = config
                    .proxy
                    .locations
                    .iter()
                    .map(|loc| loc.path.clone())
                    .collect();
                location_matchers.insert(site_id.clone(), LocationMatcher::new(patterns));
            }
        }
        location_matchers
    }

    /// Canonicalize a host supplied by a compatibility caller.
    ///
    /// Production requests arrive canonical from `synvoid-http`; this only
    /// keeps raw-host callers (admin probes, tests) working.
    pub fn canonical_or_lowercase_host(host: &str) -> String {
        canonical_host_name(host).unwrap_or_else(|| host.trim().to_ascii_lowercase())
    }

    /// Site ids whose configured domains claim `canonical_host` (exact or wildcard).
    pub fn site_ids_claiming_host(&self, canonical_host: &str) -> Vec<String> {
        let mut ids = Vec::new();
        for (site_id, keys) in &self.site_domains {
            let claims = keys.exact.iter().any(|key| key.as_ref() == canonical_host)
                || keys
                    .wildcards
                    .iter()
                    .any(|(suffix, kind)| Self::wildcard_claims(*kind, canonical_host, suffix));
            if claims {
                ids.push(site_id.clone());
            }
        }
        ids
    }

    /// Does a wildcard key claim `host`? (Phase 02 §D, finding S6c)
    ///
    /// `*.example.com` claims exactly one leading label and never the apex;
    /// `.example.com` claims the apex and any depth beneath it.
    fn wildcard_claims(kind: WildcardKind, host: &str, suffix: &str) -> bool {
        let Some(prefix) = host.strip_suffix(suffix) else {
            return false;
        };
        match kind {
            WildcardKind::OneLabel => {
                prefix.len() > 1
                    && prefix.ends_with('.')
                    && !prefix[..prefix.len() - 1].contains('.')
            }
            WildcardKind::AnyDepth => prefix.is_empty() || prefix.ends_with('.'),
        }
    }

    /// Exact-then-wildcard lookup over canonical keys; allocates nothing.
    fn lookup<'a>(
        exact: &'a HashMap<Arc<str>, Arc<SiteConfig>>,
        wildcard: &'a HashMap<Arc<str>, (Arc<SiteConfig>, WildcardKind)>,
        host: &str,
    ) -> Option<&'a Arc<SiteConfig>> {
        if let Some(site) = exact.get(host) {
            return Some(site);
        }
        // Longest suffix first, so `a.b.example.com` prefers a wildcard that
        // names `b.example.com` over one that only names `example.com`.
        if let Some((site, kind)) = wildcard.get(host) {
            if Self::wildcard_claims(*kind, host, host) {
                return Some(site);
            }
        }
        let mut start = 0;
        while let Some(offset) = host[start..].find('.') {
            start += offset + 1;
            let suffix = &host[start..];
            if suffix.is_empty() {
                break;
            }
            if let Some((site, kind)) = wildcard.get(suffix) {
                if Self::wildcard_claims(*kind, host, suffix) {
                    return Some(site);
                }
            }
        }
        None
    }

    pub fn with_plugin_manager(mut self, plugin_manager: Arc<dyn Any + Send + Sync>) -> Self {
        self.plugin_manager = Some(plugin_manager);
        self
    }

    pub fn plugin_manager(&self) -> Option<&Arc<dyn Any + Send + Sync>> {
        self.plugin_manager.as_ref()
    }

    pub fn async_minifier_client(&self) -> Option<&AsyncMinifierClient> {
        self.async_minifier_client.as_ref()
    }

    /// `reject_unknown_hosts`: is `canonical_host` one this site claims?
    ///
    /// Uses the same canonical keys and the same wildcard predicate as
    /// routing, so a host that routes to the site is never then rejected as
    /// unknown (and vice versa).
    #[inline]
    fn is_host_valid_for_site(&self, canonical_host: &str, site_config: &Arc<SiteConfig>) -> bool {
        let Some(keys) = self.site_domains.get(&site_config.site_id()) else {
            return false;
        };
        if keys.exact.iter().any(|key| key.as_ref() == canonical_host) {
            return true;
        }
        keys.wildcards
            .iter()
            .any(|(suffix, kind)| Self::wildcard_claims(*kind, canonical_host, suffix))
    }

    #[inline]
    fn parse_quictunnel_url(url: &str) -> Option<(String, u16)> {
        let trimmed = url.trim();
        if !trimmed.starts_with("quictunnel://") && !trimmed.starts_with("quictunnel:") {
            return None;
        }

        let rest = trimmed
            .trim_start_matches("quictunnel://")
            .trim_start_matches("quictunnel:");

        if let Some(colon_pos) = rest.rfind(':') {
            let peer = rest[..colon_pos].to_string();
            let port_str = &rest[colon_pos + 1..];
            if let Ok(port) = port_str.parse::<u16>() {
                return Some((peer, port));
            }
        }

        None
    }

    fn get_location_backend(
        &self,
        site_config: &Arc<SiteConfig>,
        path: &str,
    ) -> Option<RouteResult> {
        let locations = &site_config.proxy.locations;
        if locations.is_empty() {
            return None;
        }

        let site_id = site_config.site_id();
        let matcher = self.location_matchers.get(&site_id)?;

        if let Some((idx, _match_type)) = matcher.match_uri(path) {
            let location = &locations[idx];

            if let Some(ref backend) = location.backend {
                let site_id = site_config.site_id();
                return Some(match backend {
                    BackendConfig::Upstream { url } => {
                        let upstream = url
                            .clone()
                            .unwrap_or_else(|| site_config.site.upstream.get_upstream(path));

                        if let Some((peer, port)) = Self::parse_quictunnel_url(&upstream) {
                            RouteResult::Found(RouteTarget {
                                site_id: Arc::from(site_id.as_str()),
                                upstream: Arc::from(upstream.as_str()),
                                site_config: site_config.clone(),
                                static_handler: None,
                                backend_type: BackendType::QuicTunnel,
                                backend_socket: None,
                                backend_plugin: None,
                                tunnel_peer: Some(Arc::from(peer.as_str())),
                                tunnel_port: Some(port),
                                serverless_function: None,
                                php_location_config: None,
                                spin_app_name: None,
                            })
                        } else {
                            RouteResult::Found(RouteTarget {
                                site_id: Arc::from(site_id.as_str()),
                                upstream: Arc::from(upstream.as_str()),
                                site_config: site_config.clone(),
                                static_handler: None,
                                backend_type: BackendType::Upstream,
                                backend_socket: None,
                                backend_plugin: None,
                                tunnel_peer: None,
                                tunnel_port: None,
                                serverless_function: None,
                                php_location_config: None,
                                spin_app_name: None,
                            })
                        }
                    }
                    BackendConfig::FastCgi { socket } => {
                        let socket = socket
                            .clone()
                            .unwrap_or_else(|| "/run/php-fpm.sock".to_string());
                        RouteResult::Found(RouteTarget {
                            site_id: Arc::from(site_id.as_str()),
                            upstream: Arc::from(format!("fastcgi://{}", socket)),
                            site_config: site_config.clone(),
                            static_handler: None,
                            backend_type: BackendType::FastCgi,
                            backend_socket: Some(Arc::from(socket.as_str())),
                            backend_plugin: None,
                            tunnel_peer: None,
                            tunnel_port: None,
                            serverless_function: None,
                            php_location_config: None,
                            spin_app_name: None,
                        })
                    }
                    BackendConfig::AxumDynamic { socket, plugin } => {
                        let socket = socket
                            .clone()
                            .unwrap_or_else(|| "/run/synvoid/axum.sock".to_string());
                        let plugin = plugin
                            .clone()
                            .unwrap_or_else(|| "/opt/synvoid/plugins/app.so".to_string());
                        RouteResult::Found(RouteTarget {
                            site_id: Arc::from(site_id.as_str()),
                            upstream: Arc::from(format!("http://{}", socket)),
                            site_config: site_config.clone(),
                            static_handler: None,
                            backend_type: BackendType::AxumDynamic,
                            backend_socket: Some(Arc::from(socket.as_str())),
                            backend_plugin: Some(Arc::from(plugin.as_str())),
                            tunnel_peer: None,
                            tunnel_port: None,
                            serverless_function: None,
                            php_location_config: None,
                            spin_app_name: None,
                        })
                    }
                    BackendConfig::AppServer { socket } => {
                        let socket = socket.clone().unwrap_or_else(|| {
                            site_config
                                .app_server
                                .socket_path_for_site(&site_id, 0)
                                .display()
                                .to_string()
                        });
                        RouteResult::Found(RouteTarget {
                            site_id: Arc::from(site_id.as_str()),
                            upstream: Arc::from(format!("http://unix:{}:", socket)),
                            site_config: site_config.clone(),
                            static_handler: None,
                            backend_type: BackendType::AppServer,
                            backend_socket: Some(Arc::from(socket.as_str())),
                            backend_plugin: None,
                            tunnel_peer: None,
                            tunnel_port: None,
                            serverless_function: None,
                            php_location_config: None,
                            spin_app_name: None,
                        })
                    }
                    BackendConfig::Static { enabled } => {
                        if enabled.unwrap_or(false) {
                            let site_id = site_config.site_id();
                            if let Some(handler) = self.static_handlers.get(&site_id) {
                                return Some(RouteResult::Found(RouteTarget {
                                    site_id: Arc::from(site_id.as_str()),
                                    upstream: Arc::from(""),
                                    site_config: site_config.clone(),
                                    static_handler: Some(handler.clone()),
                                    backend_type: BackendType::Static,
                                    backend_socket: None,
                                    backend_plugin: None,
                                    tunnel_peer: None,
                                    tunnel_port: None,
                                    serverless_function: None,
                                    php_location_config: location.php.clone(),
                                    spin_app_name: None,
                                }));
                            }
                        }
                        RouteResult::Error("Static backend not available".to_string())
                    }
                    BackendConfig::Spin { spin_app_name } => {
                        if let Some(ref app_name) = spin_app_name {
                            let site_id = site_config.site_id();
                            return Some(RouteResult::Found(RouteTarget {
                                site_id: Arc::from(site_id.as_str()),
                                upstream: Arc::from(""),
                                site_config: site_config.clone(),
                                static_handler: None,
                                backend_type: BackendType::Spin,
                                backend_socket: None,
                                backend_plugin: None,
                                tunnel_peer: None,
                                tunnel_port: None,
                                serverless_function: None,
                                php_location_config: None,
                                spin_app_name: Some(Arc::from(app_name.clone())),
                            }));
                        }
                        RouteResult::Error("Spin backend missing app name".to_string())
                    }
                    #[cfg(feature = "mesh")]
                    BackendConfig::Mesh { upstream } => {
                        let upstream_id = upstream.clone();
                        RouteResult::Found(RouteTarget {
                            site_id: Arc::from(site_id.as_str()),
                            upstream: Arc::from(upstream_id.as_str()),
                            site_config: site_config.clone(),
                            static_handler: None,
                            backend_type: BackendType::Mesh,
                            backend_socket: None,
                            backend_plugin: None,
                            tunnel_peer: None,
                            tunnel_port: None,
                            serverless_function: None,
                            php_location_config: None,
                            spin_app_name: None,
                        })
                    }
                    #[cfg(not(feature = "mesh"))]
                    BackendConfig::Mesh { .. } => {
                        RouteResult::Error("Mesh backend not available".to_string())
                    }
                });
            }

            if let Some(ref php_config) = location.php {
                if let Some(socket) = php_config.socket.clone().or_else(|| {
                    php_config.host.as_ref().map(|h| {
                        if let Some(port) = php_config.port {
                            format!("{}:{}", h, port)
                        } else {
                            format!("{}:9000", h)
                        }
                    })
                }) {
                    let site_id = site_config.site_id();
                    return Some(RouteResult::Found(RouteTarget {
                        site_id: Arc::from(site_id.as_str()),
                        upstream: Arc::from(format!("php://{}", socket)),
                        site_config: site_config.clone(),
                        static_handler: None,
                        backend_type: BackendType::Php,
                        backend_socket: Some(Arc::from(socket.as_str())),
                        backend_plugin: None,
                        tunnel_peer: None,
                        tunnel_port: None,
                        serverless_function: None,
                        php_location_config: location.php.clone(),
                        spin_app_name: None,
                    }));
                }
            }

            if let Some(ref fastcgi_config) = location.fastcgi {
                if let Some(socket) = fastcgi_config.socket.clone() {
                    let site_id = site_config.site_id();
                    return Some(RouteResult::Found(RouteTarget {
                        site_id: Arc::from(site_id.as_str()),
                        upstream: Arc::from(format!("fastcgi://{}", socket)),
                        site_config: site_config.clone(),
                        static_handler: None,
                        backend_type: BackendType::FastCgi,
                        backend_socket: Some(Arc::from(socket.as_str())),
                        backend_plugin: None,
                        tunnel_peer: None,
                        tunnel_port: None,
                        serverless_function: None,
                        php_location_config: None,
                        spin_app_name: None,
                    }));
                }
            }

            if let Some(ref cgi_config) = location.cgi {
                if let Some(ref root) = cgi_config.root {
                    let site_id = site_config.site_id();
                    return Some(RouteResult::Found(RouteTarget {
                        site_id: Arc::from(site_id.as_str()),
                        upstream: Arc::from(format!("cgi://{}", root)),
                        site_config: site_config.clone(),
                        static_handler: None,
                        backend_type: BackendType::Cgi,
                        backend_socket: Some(Arc::from(root.as_str())),
                        backend_plugin: None,
                        tunnel_peer: None,
                        tunnel_port: None,
                        serverless_function: None,
                        php_location_config: None,
                        spin_app_name: None,
                    }));
                }
            }

            if let Some(ref proxy_config) = location.proxy {
                if let Some(ref upstream) = proxy_config.url {
                    let site_id = site_config.site_id();
                    return Some(RouteResult::Found(RouteTarget {
                        site_id: Arc::from(site_id.as_str()),
                        upstream: Arc::from(upstream.as_str()),
                        site_config: site_config.clone(),
                        static_handler: None,
                        backend_type: BackendType::Upstream,
                        backend_socket: None,
                        backend_plugin: None,
                        tunnel_peer: None,
                        tunnel_port: None,
                        serverless_function: None,
                        php_location_config: None,
                        spin_app_name: None,
                    }));
                }
            }

            if let Some(ref serverless_config) = location.serverless {
                if serverless_config.enabled {
                    if let Some(func) = serverless_config.functions.first() {
                        let site_id = site_config.site_id();
                        return Some(RouteResult::Found(RouteTarget {
                            site_id: Arc::from(site_id.as_str()),
                            upstream: Arc::from(""),
                            site_config: site_config.clone(),
                            static_handler: None,
                            backend_type: BackendType::Serverless,
                            backend_socket: None,
                            backend_plugin: None,
                            tunnel_peer: None,
                            tunnel_port: None,
                            serverless_function: Some(Arc::from(func.name.clone())),
                            php_location_config: None,
                            spin_app_name: None,
                        }));
                    }
                }
            }
        }

        None
    }

    fn route_to_target(
        &self,
        site_config: &Arc<SiteConfig>,
        path: &str,
        canonical_host: &str,
        listener_id: Option<&str>,
    ) -> RouteResult {
        // Only mesh backends consume the listener override; keep the parameter
        // meaningful (and warning-free) in non-mesh builds too.
        let _ = listener_id;
        let site_id = site_config.site_id();

        if site_config.security.reject_unknown_hosts.unwrap_or(false)
            && !self.is_host_valid_for_site(canonical_host, site_config)
        {
            return RouteResult::NotFound("Host not allowed".to_string());
        }

        if let Some(location_backend) = self.get_location_backend(site_config, path) {
            return location_backend;
        }

        if let Some(ref backend) = site_config.proxy.backend {
            match backend {
                BackendConfig::Upstream { url } => {
                    let upstream = url
                        .clone()
                        .unwrap_or_else(|| site_config.site.upstream.get_upstream(path));

                    if let Some((peer, port)) = Self::parse_quictunnel_url(&upstream) {
                        return RouteResult::Found(RouteTarget {
                            site_id: Arc::from(site_id.as_str()),
                            upstream: Arc::from(upstream.as_str()),
                            site_config: site_config.clone(),
                            static_handler: None,
                            backend_type: BackendType::QuicTunnel,
                            backend_socket: None,
                            backend_plugin: None,
                            tunnel_peer: Some(Arc::from(peer.as_str())),
                            tunnel_port: Some(port),
                            serverless_function: None,
                            php_location_config: None,
                            spin_app_name: None,
                        });
                    }

                    return RouteResult::Found(RouteTarget {
                        site_id: Arc::from(site_id.as_str()),
                        upstream: Arc::from(upstream.as_str()),
                        site_config: site_config.clone(),
                        static_handler: None,
                        backend_type: BackendType::Upstream,
                        backend_socket: None,
                        backend_plugin: None,
                        tunnel_peer: None,
                        tunnel_port: None,
                        serverless_function: None,
                        php_location_config: None,
                        spin_app_name: None,
                    });
                }
                BackendConfig::FastCgi { socket } => {
                    let socket = socket
                        .clone()
                        .unwrap_or_else(|| "/run/php-fpm.sock".to_string());
                    return RouteResult::Found(RouteTarget {
                        site_id: Arc::from(site_id.as_str()),
                        upstream: Arc::from(format!("fastcgi://{}", socket)),
                        site_config: site_config.clone(),
                        static_handler: None,
                        backend_type: BackendType::FastCgi,
                        backend_socket: Some(Arc::from(socket.as_str())),
                        backend_plugin: None,
                        tunnel_peer: None,
                        tunnel_port: None,
                        serverless_function: None,
                        php_location_config: None,
                        spin_app_name: None,
                    });
                }
                BackendConfig::AxumDynamic { socket, plugin } => {
                    let socket = socket
                        .clone()
                        .unwrap_or_else(|| "/run/synvoid/axum.sock".to_string());
                    let plugin = plugin
                        .clone()
                        .unwrap_or_else(|| "/opt/synvoid/plugins/app.so".to_string());
                    return RouteResult::Found(RouteTarget {
                        site_id: Arc::from(site_id.as_str()),
                        upstream: Arc::from(format!("http://{}", socket)),
                        site_config: site_config.clone(),
                        static_handler: None,
                        backend_type: BackendType::AxumDynamic,
                        backend_socket: Some(Arc::from(socket.as_str())),
                        backend_plugin: Some(Arc::from(plugin.as_str())),
                        tunnel_peer: None,
                        tunnel_port: None,
                        serverless_function: None,
                        php_location_config: None,
                        spin_app_name: None,
                    });
                }
                BackendConfig::AppServer { socket } => {
                    let socket = socket.clone().unwrap_or_else(|| {
                        site_config
                            .app_server
                            .socket_path_for_site(&site_id, 0)
                            .display()
                            .to_string()
                    });
                    return RouteResult::Found(RouteTarget {
                        site_id: Arc::from(site_id.as_str()),
                        upstream: Arc::from(format!("http://unix:{}:", socket)),
                        site_config: site_config.clone(),
                        static_handler: None,
                        backend_type: BackendType::AppServer,
                        backend_socket: Some(Arc::from(socket.as_str())),
                        backend_plugin: None,
                        tunnel_peer: None,
                        tunnel_port: None,
                        serverless_function: None,
                        php_location_config: None,
                        spin_app_name: None,
                    });
                }
                BackendConfig::Static { enabled } => {
                    if enabled.unwrap_or(false) {
                        if let Some(handler) = self.static_handlers.get(&site_id) {
                            return RouteResult::Found(RouteTarget {
                                site_id: Arc::from(site_id.as_str()),
                                upstream: Arc::from(""),
                                site_config: site_config.clone(),
                                static_handler: Some(handler.clone()),
                                backend_type: BackendType::Static,
                                backend_socket: None,
                                backend_plugin: None,
                                tunnel_peer: None,
                                tunnel_port: None,
                                serverless_function: None,
                                php_location_config: None,
                                spin_app_name: None,
                            });
                        }
                    }
                }
                BackendConfig::Spin { spin_app_name } => {
                    if let Some(ref app_name) = spin_app_name {
                        return RouteResult::Found(RouteTarget {
                            site_id: Arc::from(site_id.as_str()),
                            upstream: Arc::from(""),
                            site_config: site_config.clone(),
                            static_handler: None,
                            backend_type: BackendType::Spin,
                            backend_socket: None,
                            backend_plugin: None,
                            tunnel_peer: None,
                            tunnel_port: None,
                            serverless_function: None,
                            php_location_config: None,
                            spin_app_name: Some(Arc::from(app_name.clone())),
                        });
                    }
                }
                #[cfg(feature = "mesh")]
                BackendConfig::Mesh { upstream } => {
                    // Phase 03 precedence: the location-level backend already
                    // returned above; this is the site-level default. A
                    // listener-scoped override replaces the service ID for the
                    // listener that accepted the request. `ListenerId` stays
                    // local: only the resolved service ID is forwarded.
                    let upstream_id = listener_id
                        .and_then(|id| site_config.proxy.listener_backends.get(id))
                        .cloned()
                        .unwrap_or_else(|| upstream.clone());
                    return RouteResult::Found(RouteTarget {
                        site_id: Arc::from(site_id.as_str()),
                        upstream: Arc::from(upstream_id.as_str()),
                        site_config: site_config.clone(),
                        static_handler: None,
                        backend_type: BackendType::Mesh,
                        backend_socket: None,
                        backend_plugin: None,
                        tunnel_peer: None,
                        tunnel_port: None,
                        serverless_function: None,
                        php_location_config: None,
                        spin_app_name: None,
                    });
                }
                #[cfg(not(feature = "mesh"))]
                BackendConfig::Mesh { .. } => {}
            }
        }

        if let Some(ref php_config) = site_config.proxy.php {
            if let Some(socket) = php_config.socket.clone().or_else(|| {
                php_config.host.as_ref().map(|h| {
                    if let Some(port) = php_config.port {
                        format!("{}:{}", h, port)
                    } else {
                        format!("{}:9000", h)
                    }
                })
            }) {
                let _root = php_config
                    .root
                    .clone()
                    .unwrap_or_else(|| "/var/www/html".to_string());
                return RouteResult::Found(RouteTarget {
                    site_id: Arc::from(site_id.as_str()),
                    upstream: Arc::from(format!("php://{}", socket)),
                    site_config: site_config.clone(),
                    static_handler: None,
                    backend_type: BackendType::Php,
                    backend_socket: Some(Arc::from(socket.as_str())),
                    backend_plugin: None,
                    tunnel_peer: None,
                    tunnel_port: None,
                    serverless_function: None,
                    php_location_config: None,
                    spin_app_name: None,
                });
            }
        }

        if let Some(ref cgi_config) = site_config.proxy.cgi {
            if let Some(ref root) = cgi_config.root {
                return RouteResult::Found(RouteTarget {
                    site_id: Arc::from(site_id.as_str()),
                    upstream: Arc::from(format!("cgi://{}", root)),
                    site_config: site_config.clone(),
                    static_handler: None,
                    backend_type: BackendType::Cgi,
                    backend_socket: Some(Arc::from(root.as_str())),
                    backend_plugin: None,
                    tunnel_peer: None,
                    tunnel_port: None,
                    serverless_function: None,
                    php_location_config: None,
                    spin_app_name: None,
                });
            }
        }

        if site_config.app_server.enabled.unwrap_or(false) {
            let socket = site_config
                .app_server
                .socket_path_for_site(&site_id, 0)
                .display()
                .to_string();
            return RouteResult::Found(RouteTarget {
                site_id: Arc::from(site_id.as_str()),
                upstream: Arc::from(format!("http://unix:{}:", socket)),
                site_config: site_config.clone(),
                static_handler: None,
                backend_type: BackendType::AppServer,
                backend_socket: Some(Arc::from(socket.as_str())),
                backend_plugin: None,
                tunnel_peer: None,
                tunnel_port: None,
                serverless_function: None,
                php_location_config: None,
                spin_app_name: None,
            });
        }

        let static_handler = self.static_handlers.get(&site_id).cloned();
        if let Some(ref handler) = static_handler {
            if handler.get_matching_location(path).is_some() {
                return RouteResult::Found(RouteTarget {
                    site_id: Arc::from(site_id.as_str()),
                    upstream: Arc::from(""),
                    site_config: site_config.clone(),
                    static_handler: Some(handler.clone()),
                    backend_type: BackendType::Static,
                    backend_socket: None,
                    backend_plugin: None,
                    tunnel_peer: None,
                    tunnel_port: None,
                    serverless_function: None,
                    php_location_config: None,
                    spin_app_name: None,
                });
            }
        }

        let upstream = site_config.site.upstream.get_upstream(path);
        RouteResult::Found(RouteTarget {
            site_id: Arc::from(site_id.as_str()),
            upstream: Arc::from(upstream.as_str()),
            site_config: site_config.clone(),
            static_handler,
            backend_type: BackendType::Upstream,
            backend_socket: None,
            backend_plugin: None,
            tunnel_peer: None,
            tunnel_port: None,
            serverless_function: None,
            php_location_config: None,
            spin_app_name: None,
        })
    }

    pub fn route(&self, host: &str, path: &str) -> RouteResult {
        self.route_with_local_addr(host, path, None)
    }

    /// Route a request through the table for the listener that accepted it.
    ///
    /// The host is canonicalized here so raw callers keep working; the
    /// production path is [`Self::route_canonical`].
    pub fn route_with_listener_id(
        &self,
        host: &str,
        path: &str,
        listener_id: Option<&str>,
    ) -> RouteResult {
        let canonical = Self::canonical_or_lowercase_host(host);
        self.route_canonical(&canonical, path, listener_id)
    }

    /// Route a request whose host is already canonical (Phase 02 §D, O5/O6).
    ///
    /// The exact-match path borrows the host and the wildcard walk reslices it,
    /// so a canonical host costs no allocation here. Callers that did not
    /// canonicalize at parse time must use [`Self::route_with_listener_id`].
    pub fn route_canonical(
        &self,
        host: &str,
        path: &str,
        listener_id: Option<&str>,
    ) -> RouteResult {
        match listener_id {
            Some(listener_id) => {
                // Keyed by `String` so this borrows the request's listener
                // name: `ListenerId::new` would allocate per request.
                let Some(table) = self.listener_tables.get(listener_id) else {
                    return RouteResult::NotFound(format!(
                        "No routing table for listener: {listener_id}"
                    ));
                };
                self.route_with_table(
                    host,
                    path,
                    &table.exact,
                    &table.wildcard,
                    table.default_site.as_ref(),
                    Some(listener_id),
                )
            }
            None => self.route_with_table(
                host,
                path,
                &self.domain_map,
                &self.wildcard_domains,
                None,
                None,
            ),
        }
    }

    /// Resolve through a per-connection memo first (Phase 02 §E).
    ///
    /// A memo hit skips the table walk; an epoch change, or a different
    /// `(host, path, listener)` key, falls through to
    /// [`Self::route_canonical`].
    pub fn route_with_memo(
        &self,
        memo: &mut RouteMemo,
        host: &str,
        path: &str,
        listener_id: Option<&str>,
    ) -> RouteResult {
        memo.route(self, host, path, listener_id)
    }

    fn route_with_table(
        &self,
        host: &str,
        path: &str,
        exact: &HashMap<Arc<str>, Arc<SiteConfig>>,
        wildcard: &HashMap<Arc<str>, (Arc<SiteConfig>, WildcardKind)>,
        default_site: Option<&Arc<SiteConfig>>,
        listener_id: Option<&str>,
    ) -> RouteResult {
        if let Some(site_config) = Self::lookup(exact, wildcard, host) {
            return self.route_to_target(site_config, path, host, listener_id);
        }

        if let Some(site_config) = default_site {
            return self.route_to_target(site_config, path, host, listener_id);
        }

        self.fallback_route(host)
    }

    fn fallback_route(&self, host: &str) -> RouteResult {
        match self.fallback_mode.as_str() {
            "return_404" => RouteResult::NotFound(format!("No site configured for host: {}", host)),
            "proxy_to" => {
                if let Some(upstream) = &self.fallback_upstream {
                    let default_site = SiteConfig::default_fallback_site(upstream.clone());
                    let site_id = default_site.site_id();
                    let static_handler = self.static_handlers.get(&site_id).cloned();

                    RouteResult::Found(RouteTarget {
                        site_id: Arc::from(site_id.as_str()),
                        upstream: Arc::from(upstream.as_str()),
                        site_config: Arc::new(default_site),
                        static_handler,
                        backend_type: BackendType::Upstream,
                        backend_socket: None,
                        backend_plugin: None,
                        tunnel_peer: None,
                        tunnel_port: None,
                        serverless_function: None,
                        php_location_config: None,
                        spin_app_name: None,
                    })
                } else {
                    RouteResult::Error(
                        "Fallback mode is 'proxy_to' but no upstream configured".to_string(),
                    )
                }
            }
            _ => RouteResult::NotFound(format!("No site configured for host: {}", host)),
        }
    }

    /// Route a request through the combined compatibility table.
    ///
    /// `local_addr` is diagnostic only. Production callers use
    /// [`Self::route_with_listener_id`] so a request cannot resolve a site
    /// from another listener's membership.
    pub fn route_with_local_addr(
        &self,
        host: &str,
        path: &str,
        _local_addr: Option<SocketAddr>,
    ) -> RouteResult {
        let canonical = Self::canonical_or_lowercase_host(host);
        self.route_with_table(
            &canonical,
            path,
            &self.domain_map,
            &self.wildcard_domains,
            None,
            None,
        )
    }

    // Phase 02 deleted the `update_sites` entry point rather than fixing it: it
    // rebuilt the global tables but could not rebuild the per-listener ones, so
    // a caller with listener-scoped routing would have served the previous
    // site's upstream. A reload builds a replacement `Router`, whose new epoch
    // invalidates every memo and whose constructor rebuilds every table together.

    #[cfg(feature = "mesh")]
    pub fn update_static_handler_mesh_config(
        &self,
        site_id: &str,
        image_protection: Option<MeshImageProtectionConfig>,
        compression: Option<MeshCompressionConfig>,
        minification: Option<MeshMinificationConfig>,
    ) -> Option<Arc<StaticFileHandler>> {
        self.static_handlers.get(site_id).map(|handler| {
            let new_handler =
                (**handler)
                    .clone()
                    .with_mesh_config(image_protection, compression, minification);
            Arc::new(new_handler)
        })
    }
}

/// Single-entry per-connection route memo (Phase 02 §E, finding O6).
///
/// `RouteTarget` is path-dependent (location backends, `site.upstream`
/// selection), so the memo key is `(host, path, listener)` and a stored target
/// is only reused for an identical key. The router epoch is part of the key: a
/// rebuild, a reload, or a replaced `Router` invalidates every memo without a
/// shared cache or any extra notification.
#[derive(Debug, Clone, Default)]
pub struct RouteMemo {
    epoch: u64,
    host: String,
    path: String,
    listener: Option<String>,
    target: Option<Arc<RouteTarget>>,
}

impl RouteMemo {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop the stored target; the next lookup goes back to the tables.
    pub fn invalidate(&mut self) {
        self.target = None;
    }

    /// The target this memo holds for `(router, host, path, listener)`, if any.
    pub fn get(
        &self,
        router: &Router,
        host: &str,
        path: &str,
        listener_id: Option<&str>,
    ) -> Option<Arc<RouteTarget>> {
        if self.epoch != router.epoch
            || self.host != host
            || self.path != path
            || self.listener.as_deref() != listener_id
        {
            return None;
        }
        self.target.clone()
    }

    /// Resolve `host` (already canonical) and remember the outcome.
    ///
    /// Only a successful route is memoized: a `NotFound` may depend on state
    /// the key does not capture, and caching it would turn a transient miss
    /// into a sticky one.
    pub fn route(
        &mut self,
        router: &Router,
        host: &str,
        path: &str,
        listener_id: Option<&str>,
    ) -> RouteResult {
        if let Some(target) = self.get(router, host, path, listener_id) {
            return RouteResult::Found((*target).clone());
        }

        match router.route_canonical(host, path, listener_id) {
            RouteResult::Found(target) => {
                let target = Arc::new(target);
                self.store(router, host, path, listener_id, Arc::clone(&target));
                RouteResult::Found((*target).clone())
            }
            other => {
                self.invalidate();
                other
            }
        }
    }

    fn store(
        &mut self,
        router: &Router,
        host: &str,
        path: &str,
        listener_id: Option<&str>,
        target: Arc<RouteTarget>,
    ) {
        self.epoch = router.epoch;
        Self::assign(&mut self.host, host);
        Self::assign(&mut self.path, path);
        match listener_id {
            Some(listener) => {
                let stored = self.listener.get_or_insert_with(String::new);
                stored.clear();
                stored.push_str(listener);
            }
            None => self.listener = None,
        }
        self.target = Some(target);
    }

    /// Replace a string's contents, reusing its capacity after the first use.
    fn assign(stored: &mut String, value: &str) {
        stored.clear();
        stored.push_str(value);
    }
}

impl Default for Router {
    fn default() -> Self {
        Router {
            domain_map: HashMap::new(),
            wildcard_domains: HashMap::new(),
            fallback_mode: "return_404".to_string(),
            fallback_upstream: None,
            static_handlers: HashMap::new(),
            async_minifier_client: None,
            plugin_manager: None,
            site_domains: HashMap::new(),
            location_matchers: HashMap::new(),
            listener_tables: HashMap::new(),
            // Epoch 0 means "never built", so no memo captured earlier can
            // match this instance.
            epoch: 0,
        }
    }
}

use arc_swap::ArcSwap;

/// Atomic, generation-swappable request router for hot reload.
///
/// Callers take one [`Arc<Router>`] snapshot per request (or per connection
/// when paired with [`RouteMemo`] epoch checks) so routing and upstream tables
/// can change without restarting listeners.
#[derive(Clone)]
pub struct RouterHandle {
    inner: Arc<ArcSwap<Router>>,
}

impl RouterHandle {
    pub fn new(router: Router) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(router)),
        }
    }

    pub fn load(&self) -> Arc<Router> {
        self.inner.load_full()
    }

    pub fn store(&self, router: Router) {
        self.inner.store(Arc::new(router));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(domains: &[&str], upstream: &str) -> SiteConfig {
        let mut site = SiteConfig::default();
        site.site.domains = domains.iter().map(|domain| domain.to_string()).collect();
        site.site.upstream.default = upstream.to_string();
        site
    }

    fn router(sites: Vec<SiteConfig>) -> Router {
        let mut main = MainConfig::default_config();
        main.server.host = "127.0.0.1".to_string();
        main.server.port = 18080;
        main.admin.enabled = false;
        main.metrics.enabled = false;
        let sites = sites
            .into_iter()
            .map(|site| (site.site_id(), site))
            .collect::<HashMap<_, _>>();
        Router::new(&main, sites)
    }

    fn site_of(result: RouteResult) -> String {
        match result {
            RouteResult::Found(target) => target.site_id.to_string(),
            other => panic!("expected a route, got {other:?}"),
        }
    }

    fn upstream_of(result: RouteResult) -> String {
        match result {
            RouteResult::Found(target) => target.upstream.to_string(),
            other => panic!("expected a route, got {other:?}"),
        }
    }

    #[test]
    fn route_matches_host_with_port() {
        let router = router(vec![site(&["example.com"], "http://127.0.0.1:9001")]);
        for host in ["example.com", "example.com:8443", "example.com:80"] {
            assert_eq!(
                site_of(router.route(host, "/")),
                "example.com",
                "host {host}"
            );
        }
    }

    #[test]
    fn route_matches_ipv6_literal_with_port() {
        let router = router(vec![site(&["::1"], "http://127.0.0.1:9001")]);
        for host in ["[::1]:8443", "[::1]"] {
            assert_eq!(site_of(router.route(host, "/")), "::1", "host {host}");
        }
    }

    #[test]
    fn route_ignores_trailing_dot_and_case() {
        let router = router(vec![site(&["example.com"], "http://127.0.0.1:9001")]);
        for host in ["example.com.", "EXAMPLE.com", "Example.Com.:8080"] {
            assert_eq!(
                site_of(router.route(host, "/")),
                "example.com",
                "host {host}"
            );
        }
    }

    #[test]
    fn route_keeps_www_equivalence() {
        let plain = router(vec![site(&["example.com"], "http://127.0.0.1:9001")]);
        assert_eq!(site_of(plain.route("www.example.com", "/")), "example.com");

        let www = router(vec![site(&["www.example.com"], "http://127.0.0.1:9002")]);
        assert_eq!(site_of(www.route("example.com", "/")), "www.example.com");
    }

    #[test]
    fn wildcard_matches_one_label_and_suffix_matches_many() {
        let one_label = router(vec![site(&["*.example.com"], "http://127.0.0.1:9001")]);
        assert_eq!(
            site_of(one_label.route("api.example.com", "/")),
            "*.example.com"
        );
        assert!(
            matches!(
                one_label.route("deep.api.example.com", "/"),
                RouteResult::NotFound(_)
            ),
            "`*.example.com` claims exactly one label"
        );
        assert!(
            matches!(
                one_label.route("example.com", "/"),
                RouteResult::NotFound(_)
            ),
            "`*.example.com` does not claim the apex"
        );

        let any_depth = router(vec![site(&[".example.com"], "http://127.0.0.1:9002")]);
        for host in ["api.example.com", "deep.api.example.com", "example.com"] {
            assert_eq!(
                site_of(any_depth.route(host, "/")),
                ".example.com",
                "host {host}"
            );
        }
    }

    #[test]
    fn route_memo_is_invalidated_by_reload() {
        let first = router(vec![site(&["example.com"], "http://127.0.0.1:9001")]);
        let mut memo = RouteMemo::new();

        assert_eq!(
            site_of(first.route_with_memo(&mut memo, "example.com", "/", None)),
            "example.com"
        );
        let epoch_before = first.epoch();
        assert!(memo.get(&first, "example.com", "/", None).is_some());

        // A reload builds a replacement router; the memo must not serve the
        // previous target even though `(host, path, listener)` is identical.
        let replacement = router(vec![site(&["example.com"], "http://127.0.0.1:9002")]);

        assert!(
            replacement.epoch() > epoch_before,
            "reload must bump the epoch"
        );
        assert!(
            memo.get(&replacement, "example.com", "/", None).is_none(),
            "a memo from the previous epoch must not be served"
        );
        let after = replacement.route_with_memo(&mut memo, "example.com", "/", None);
        assert_eq!(site_of(after), "example.com");
        assert_eq!(
            upstream_of(replacement.route_with_memo(&mut memo, "example.com", "/", None)),
            "http://127.0.0.1:9002"
        );
    }

    #[test]
    fn router_handle_store_publishes_a_new_epoch() {
        let first = router(vec![site(&["example.com"], "http://127.0.0.1:9001")]);
        let handle = RouterHandle::new(first);
        let epoch_before = handle.load().epoch();
        let replacement = router(vec![site(&["example.com"], "http://127.0.0.1:9002")]);
        handle.store(replacement);
        assert!(
            handle.load().epoch() > epoch_before,
            "store must publish a new router generation"
        );
        assert_eq!(
            upstream_of(handle.load().route("example.com", "/")),
            "http://127.0.0.1:9002"
        );
    }

    #[test]
    fn rebuild_from_sites_reuses_minifier_client_and_bumps_epoch() {
        let mut main = MainConfig::default_config();
        main.server.host = "127.0.0.1".to_string();
        main.server.port = 18080;
        main.admin.enabled = false;
        main.metrics.enabled = false;
        let first_sites = vec![site(&["example.com"], "http://127.0.0.1:9001")];
        let first_map = first_sites
            .into_iter()
            .map(|site| (site.site_id(), site))
            .collect::<HashMap<_, _>>();
        let first = Router::new(&main, first_map);
        let epoch_before = first.epoch();

        let mut second_sites = HashMap::new();
        second_sites.insert(
            "example.com".to_string(),
            site(&["example.com"], "http://127.0.0.1:9002"),
        );
        let rebuilt = Router::rebuild_from_sites(&main, second_sites, &first);
        assert!(rebuilt.epoch() > epoch_before);
        assert_eq!(
            upstream_of(rebuilt.route("example.com", "/")),
            "http://127.0.0.1:9002"
        );
        assert!(
            rebuilt.async_minifier_client().is_some(),
            "rebuild keeps async minifier infrastructure"
        );
    }

    #[test]
    fn route_memo_is_keyed_by_path() {
        let mut site = site(&["example.com"], "http://127.0.0.1:9001");
        site.site
            .upstream
            .routes
            .insert("/api".to_string(), "http://127.0.0.1:9002".to_string());
        let router = router(vec![site]);
        let mut memo = RouteMemo::new();

        assert_eq!(
            upstream_of(router.route_with_memo(&mut memo, "example.com", "/", None)),
            "http://127.0.0.1:9001"
        );
        assert_eq!(
            upstream_of(router.route_with_memo(&mut memo, "example.com", "/api/items", None)),
            "http://127.0.0.1:9002"
        );
    }
}
