use crate::components::layout::Capabilities;
use crate::services::api::ApiService;
use crate::types::{MasterStatus, MeshAdminStatus, SystemInfo};
use serde::Deserialize;
use yew::prelude::*;

/// The exact set the backend accepts (`src/log_controller.rs`), matched
/// case-insensitively and stored lowercased. Anything else is a 400.
const LOG_LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];

/// Extracts the log level from `StatusResponse.message`.
///
/// The backend has no dedicated field for it — `GET /config/log-level` returns
/// `{"status":"success","message":"Current log level: info"}`, so the value
/// only exists as trailing prose. Returns `None` for any message shape that
/// does not end in a recognised level, so a future wording change degrades to
/// "unknown" rather than silently selecting the wrong option.
fn parse_log_level(message: &str) -> Option<String> {
    let tail = message.rsplit(':').next()?.trim().to_ascii_lowercase();
    if LOG_LEVELS.contains(&tail.as_str()) {
        Some(tail)
    } else {
        None
    }
}

/// The `waf` section of the root `/health` report (`src/admin/mod.rs`).
///
/// Every field is optional: the section only exists once the worker built a
/// WAF handle, and a build without one omits it entirely. `asn` is
/// `"disabled"`, `"no_geoip"`, or `"active"`; `asn_provider_database` is the
/// `[geoip]` path (suffixed `(not loaded)` when the file is missing),
/// `"list-only"`, or absent.
#[derive(Deserialize)]
struct WafPolicy {
    #[serde(default)]
    policy_generation: Option<u64>,
    #[serde(default)]
    asn: Option<String>,
    #[serde(default)]
    asn_provider_database: Option<String>,
}

/// One-shot load state for the WAF card. `Unavailable` covers both a failed
/// request and a body without a `waf` section, so the card always settles on a
/// definite message instead of shimmering or spinning forever.
enum WafState {
    Loading,
    Loaded(WafPolicy),
    Unavailable,
}

/// Tailwind colour for the reported `asn` state. `no_geoip` means enforcement
/// is enabled but no database is loaded, so ASN thresholds cannot fire —
/// louder than a deliberately `disabled` tracker, quieter than an `active` one.
fn asn_state_class(state: Option<&str>) -> &'static str {
    match state {
        Some("active") => "text-green-500",
        Some("no_geoip") => "text-yellow-500",
        _ => "text-secondary",
    }
}

#[derive(Properties, PartialEq)]
pub struct SystemStatusProps {
    /// The `/mesh/*` endpoints this page reads are registered behind the
    /// backend `mesh` feature. Without this gate the page rendered an empty
    /// "Mesh Status" card and still offered the genesis-key action, because
    /// the visibility guard below fell back to `.unwrap_or(true)` when the
    /// fetch failed.
    pub capabilities: Capabilities,
}

#[function_component]
pub fn SystemStatus(props: &SystemStatusProps) -> Html {
    let mesh_enabled = props.capabilities.mesh_admin;
    let system_info = use_state(|| None as Option<SystemInfo>);
    let master_status = use_state(|| None as Option<MasterStatus>);
    let mesh_status = use_state(|| None as Option<MeshAdminStatus>);
    // Distinguishes "mesh request still in flight" from "mesh request failed",
    // so the card stops shimmering forever on the latter.
    let mesh_failed = use_state(|| false);
    let error = use_state(|| None as Option<String>);
    let show_genesis_modal = use_state(|| false);
    let genesis_key_input = use_state(String::new);
    let deriving_key = use_state(|| false);
    let derive_error = use_state(|| None as Option<String>);
    let derive_success = use_state(|| None as Option<String>);

    // Config operations (`/config/reload`, `GET|PUT /config/log-level`).
    let reloading_config = use_state(|| false);
    let saving_log_level = use_state(|| false);
    let current_log_level = use_state(|| None as Option<String>);
    let config_notice = use_state(|| None as Option<String>);
    let config_notice_is_error = use_state(|| false);

    // WAF/ASN policy state is only reported by the root `/health` endpoint
    // (outside `/api`), so it is fetched separately from the status calls.
    let waf_state = use_state(|| WafState::Loading);

    {
        let system_info = system_info.clone();
        let master_status = master_status.clone();
        let mesh_status = mesh_status.clone();
        let mesh_failed = mesh_failed.clone();
        let error = error.clone();
        use_effect_with(mesh_enabled, move |mesh_enabled| {
            let system_info = system_info.clone();
            let master_status = master_status.clone();
            let mesh_status = mesh_status.clone();
            let mesh_failed = mesh_failed.clone();
            let error = error.clone();
            // Skip the mesh fetch entirely on a build without the feature
            // rather than firing a request that can only 404.
            let mesh_enabled = *mesh_enabled;
            wasm_bindgen_futures::spawn_local(async move {
                let api = ApiService::new();
                match api.get_system_info().await {
                    Ok(info) => system_info.set(Some(info)),
                    Err(e) => error.set(Some(e.to_string())),
                }
                // Canonical supervisor endpoint (`/system/supervisor`).
                match api.get_supervisor().await {
                    Ok(status) => master_status.set(Some(status)),
                    Err(e) => error.set(Some(e.to_string())),
                }
                if mesh_enabled {
                    match api.get_mesh_status().await {
                        Ok(status) => mesh_status.set(Some(status)),
                        Err(_) => mesh_failed.set(true),
                    }
                }
            });
        });
    }

    let on_provide_genesis_key = {
        let genesis_key_input_for_send = genesis_key_input.clone();
        let deriving_key = deriving_key.clone();
        let derive_error = derive_error.clone();
        let derive_success = derive_success.clone();
        let show_genesis_modal_for_close = show_genesis_modal.clone();
        let mesh_status = mesh_status.clone();
        Callback::from(move |_e: MouseEvent| {
            let genesis_key_input = genesis_key_input_for_send.clone();
            let deriving_key = deriving_key.clone();
            let derive_error = derive_error.clone();
            let derive_success = derive_success.clone();
            let show_genesis_modal = show_genesis_modal_for_close.clone();
            let mesh_status = mesh_status.clone();
            deriving_key.set(true);
            derive_error.set(None);
            derive_success.set(None);
            wasm_bindgen_futures::spawn_local(async move {
                let api = ApiService::new();
                match api.derive_signing_key(&genesis_key_input).await {
                    Ok(response) => {
                        if response.success {
                            derive_success.set(Some(response.message));
                            genesis_key_input.set(String::new());
                            show_genesis_modal.set(false);
                            if let Ok(status) = api.get_mesh_status().await {
                                mesh_status.set(Some(status));
                            }
                        } else {
                            derive_error.set(Some(response.message));
                        }
                    }
                    Err(e) => {
                        derive_error.set(Some(e.to_string()));
                    }
                }
                deriving_key.set(false);
            });
        })
    };

    let genesis_key_input_for_render = genesis_key_input.clone();
    let show_genesis_modal_for_render = show_genesis_modal.clone();

    let format_uptime = |secs: Option<u64>| -> String {
        match secs {
            Some(s) => {
                let days = s / 86400;
                let hours = (s % 86400) / 3600;
                let minutes = (s % 3600) / 60;
                if days > 0 {
                    format!("{}d {}h {}m", days, hours, minutes)
                } else if hours > 0 {
                    format!("{}h {}m", hours, minutes)
                } else {
                    format!("{}m", minutes)
                }
            }
            None => "N/A".to_string(),
        }
    };

    // Fail closed: without the `mesh` feature the status can never load, and the
    // previous `.unwrap_or(true)` therefore offered a button that could only
    // return 404. Show it only when mesh is compiled in AND the status says
    // this node still needs a signing key.
    let show_genesis_modal_button = if mesh_enabled
        && !(*mesh_status)
            .as_ref()
            .map(|s| s.is_global_node && s.signing_key_derived)
            .unwrap_or(true)
    {
        let show_modal = show_genesis_modal.clone();
        Some(Callback::from(move |_| show_modal.set(true)))
    } else {
        None
    };

    let genesis_key_input_for_disable = if *show_genesis_modal_for_render {
        Some(genesis_key_input_for_render.clone())
    } else {
        None
    };

    let modal_input_callback = if *show_genesis_modal_for_render {
        let genesis_key_input = genesis_key_input_for_render.clone();
        Some(Callback::from(move |e: InputEvent| {
            let input = e.target_unchecked_into::<web_sys::HtmlTextAreaElement>();
            genesis_key_input.set(input.value());
        }))
    } else {
        None
    };

    let modal_cancel_callback = if *show_genesis_modal_for_render {
        let genesis_key_input = genesis_key_input_for_render.clone();
        let show_modal = show_genesis_modal_for_render.clone();
        let derive_error_for_cancel = derive_error.clone();
        Some(Callback::from(move |_| {
            show_modal.set(false);
            genesis_key_input.set(String::new());
            derive_error_for_cancel.set(None);
        }))
    } else {
        None
    };

    // Load the current log level once. The backend reports it inside the
    // prose of `StatusResponse.message` ("Current log level: info") rather
    // than as a dedicated field, so it has to be parsed out of the string.
    {
        let current_log_level = current_log_level.clone();

        use_effect_with((), move |_| {
            let current_log_level = current_log_level.clone();

            wasm_bindgen_futures::spawn_local(async move {
                match ApiService::new().get_log_level().await {
                    Ok(status) => {
                        current_log_level.set(parse_log_level(&status.message));
                    }
                    Err(e) => {
                        tracing::warn!("failed to read current log level: {}", e);
                    }
                }
            });

            || ()
        });
    }

    // One fetch on mount. `/health` is a liveness endpoint and
    // `/config/reload` reports its own outcome, so this card does not poll: it
    // is a snapshot of the policy generation and ASN enforcement in effect.
    {
        let waf_state = waf_state.clone();

        use_effect_with((), move |_| {
            let waf_state = waf_state.clone();

            wasm_bindgen_futures::spawn_local(async move {
                let next = match ApiService::new().health_json().await {
                    Ok(body) => body
                        .get("waf")
                        .and_then(|waf| serde_json::from_value::<WafPolicy>(waf.clone()).ok())
                        .map(WafState::Loaded)
                        // A missing section and an unparseable one are the same
                        // operator-visible fact — this worker reports no WAF
                        // policy — so both settle on the quiet fallback.
                        .unwrap_or(WafState::Unavailable),
                    Err(e) => {
                        tracing::debug!("failed to read WAF state from /health: {}", e);
                        WafState::Unavailable
                    }
                };
                waf_state.set(next);
            });

            || ()
        });
    }

    let on_reload_config = {
        let reloading_config = reloading_config.clone();
        let config_notice = config_notice.clone();
        let config_notice_is_error = config_notice_is_error.clone();

        Callback::from(move |_: MouseEvent| {
            let reloading_config = reloading_config.clone();
            let config_notice = config_notice.clone();
            let config_notice_is_error = config_notice_is_error.clone();
            reloading_config.set(true);
            config_notice.set(None);

            wasm_bindgen_futures::spawn_local(async move {
                match ApiService::new().reload_config().await {
                    Ok(result) => {
                        // `POST /config/reload` reports three outcomes in
                        // `status`: `"failed"` (main.toml unreadable or
                        // invalid, previous policy still serving),
                        // `"no_op_already_absent"` (a runtime-mesh refusal, or
                        // no worker-local WAF to rebuild), and `"applied"` —
                        // possibly carrying failed-site, MIME/detector, or
                        // restart-required detail in `message`. Only `message`
                        // says what happened to which sites and whether
                        // `synvoid --rehash` is still needed, so it is shown
                        // verbatim instead of a generic notice; `applied()`
                        // decides the styling.
                        config_notice.set(Some(format!(
                            "{} (target: {})",
                            result.message,
                            result.target_display()
                        )));
                        config_notice_is_error.set(!result.applied());
                    }
                    Err(e) => {
                        config_notice.set(Some(format!("Reload failed: {}", e)));
                        config_notice_is_error.set(true);
                    }
                }
                reloading_config.set(false);
            });
        })
    };

    let on_log_level_change = {
        let saving_log_level = saving_log_level.clone();
        let current_log_level = current_log_level.clone();
        let config_notice = config_notice.clone();
        let config_notice_is_error = config_notice_is_error.clone();

        Callback::from(move |e: Event| {
            let select: web_sys::HtmlSelectElement = e.target_unchecked_into();
            let level = select.value();

            let saving_log_level = saving_log_level.clone();
            let current_log_level = current_log_level.clone();
            let config_notice = config_notice.clone();
            let config_notice_is_error = config_notice_is_error.clone();
            saving_log_level.set(true);

            wasm_bindgen_futures::spawn_local(async move {
                match ApiService::new().set_log_level(&level).await {
                    Ok(result) => {
                        if result.applied() {
                            current_log_level.set(Some(level.clone()));
                            config_notice.set(Some(result.message.clone()));
                            config_notice_is_error.set(false);
                        } else {
                            config_notice
                                .set(Some(format!("Log level unchanged ({})", result.status)));
                            config_notice_is_error.set(true);
                        }
                    }
                    Err(e) => {
                        config_notice.set(Some(format!("Failed to set log level: {}", e)));
                        config_notice_is_error.set(true);
                    }
                }
                saving_log_level.set(false);
            });
        })
    };

    html! {
        <div class="space-y-6">
            <div class="flex justify-between items-center">
                <h1 class="text-2xl font-bold">{ "System Status" }</h1>
            </div>

            if let Some(err) = &*error {
                <div class="bg-red-500/10 border border-red-500 rounded-lg p-4 text-red-500">
                    { err }
                </div>
            }

            <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
                <div class="bg-secondary rounded-lg border border-default p-6">
                    <h2 class="text-lg font-semibold mb-4">{ "System Information" }</h2>
                    if let Some(info) = &*system_info {
                        <div class="space-y-3">
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "Version" }</span>
                                <span class="text-primary font-medium">{ &info.version }</span>
                            </div>
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "Build" }</span>
                                <span class="text-primary font-medium">{ &info.build_timestamp }</span>
                            </div>
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "Architecture" }</span>
                                <span class="text-primary font-medium">{ &info.architecture }</span>
                            </div>
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "Running Mode" }</span>
                                <span class="text-primary font-medium">{ &info.running_mode }</span>
                            </div>
                            <div class="mt-4">
                                <span class="text-secondary">{ "Features" }</span>
                                <div class="flex flex-wrap gap-2 mt-2">
                                    { for info.features.iter().map(|f| {
                                        html! {
                                            <span class="px-2 py-1 bg-tertiary rounded text-sm">
                                                { f }
                                            </span>
                                        }
                                    }) }
                                </div>
                            </div>
                        </div>
                    } else {
                        <div class="animate-pulse">
                            <div class="h-4 bg-tertiary rounded w-3/4 mb-2"></div>
                            <div class="h-4 bg-tertiary rounded w-1/2"></div>
                        </div>
                    }
                </div>

                <div class="bg-secondary rounded-lg border border-default p-6">
                    <h2 class="text-lg font-semibold mb-4">{ "Supervisor Process" }</h2>
                    if let Some(status) = &*master_status {
                        <div class="space-y-3">
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "Status" }</span>
                                <span class={if status.running { "text-green-500 font-medium" } else { "text-red-500 font-medium" }}>
                                    { if status.running { "Running" } else { "Stopped" } }
                                </span>
                            </div>
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "PID" }</span>
                                <span class="text-primary font-medium">
                                    { status.pid.map(|p| p.to_string()).unwrap_or_else(|| "N/A".to_string()) }
                                </span>
                            </div>
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "Uptime" }</span>
                                <span class="text-primary font-medium">{ format_uptime(status.uptime_secs) }</span>
                            </div>
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "Mode" }</span>
                                <span class="text-primary font-medium">{ &status.mode }</span>
                            </div>
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "Worker Mode" }</span>
                                <span class="text-primary font-medium">{ &status.worker_mode }</span>
                            </div>
                        </div>
                    } else {
                        <div class="animate-pulse">
                            <div class="h-4 bg-tertiary rounded w-3/4 mb-2"></div>
                            <div class="h-4 bg-tertiary rounded w-1/2"></div>
                        </div>
                    }
                </div>
            </div>

            if let Some(status) = &*master_status {
                <div class="bg-secondary rounded-lg border border-default p-6">
                    <h2 class="text-lg font-semibold mb-4">{ "Request Statistics" }</h2>
                    <div class="grid grid-cols-2 md:grid-cols-4 gap-4">
                        <div class="text-center">
                            <div class="text-2xl font-bold text-primary">{ status.metrics.total_requests }</div>
                            <div class="text-sm text-secondary">{ "Total Requests" }</div>
                        </div>
                        <div class="text-center">
                            <div class="text-2xl font-bold text-green-500">{ status.metrics.proxied }</div>
                            <div class="text-sm text-secondary">{ "Proxied" }</div>
                        </div>
                        <div class="text-center">
                            <div class="text-2xl font-bold text-red-500">{ status.metrics.blocked }</div>
                            <div class="text-sm text-secondary">{ "Blocked" }</div>
                        </div>
                        <div class="text-center">
                            <div class="text-2xl font-bold text-yellow-500">{ status.metrics.challenged }</div>
                            <div class="text-sm text-secondary">{ "Challenged" }</div>
                        </div>
                    </div>
                    <div class="grid grid-cols-2 md:grid-cols-4 gap-4 mt-4">
                        <div class="text-center">
                            <div class="text-2xl font-bold text-primary">{ status.metrics.requests_per_second.round() }</div>
                            <div class="text-sm text-secondary">{ "Req/sec" }</div>
                        </div>
                        <div class="text-center">
                            <div class="text-2xl font-bold text-primary">{ status.metrics.current_concurrent }</div>
                            <div class="text-sm text-secondary">{ "Active Connections" }</div>
                        </div>
                        <div class="text-center">
                            <div class="text-2xl font-bold text-primary">{ status.metrics.peak_concurrent }</div>
                            <div class="text-sm text-secondary">{ "Peak Connections" }</div>
                        </div>
                        <div class="text-center">
                            <div class="text-2xl font-bold text-red-500">{ status.metrics.errors }</div>
                            <div class="text-sm text-secondary">{ "Errors" }</div>
                        </div>
                    </div>
                </div>
            }

            <div class="bg-secondary rounded-lg border border-default p-6">
                <h2 class="text-lg font-semibold mb-4">{ "Architecture" }</h2>
                <div class="flex items-center justify-center p-4">
                    <div class="flex items-center gap-8">
                        <div class="text-center">
                            <div class="w-24 h-24 rounded-full bg-action-600 flex items-center justify-center text-white font-bold text-lg">
                                { "Supervisor" }
                            </div>
                            <p class="text-sm text-secondary mt-2">{ "Lifecycle" }</p>
                        </div>
                        <div class="w-16 h-1 bg-tertiary"></div>
                        <div class="text-center">
                            <div class="w-24 h-24 rounded-full bg-green-600 flex items-center justify-center text-white font-bold text-lg">
                                { "Workers" }
                            </div>
                            <p class="text-sm text-secondary mt-2">{ "Request Handler" }</p>
                        </div>
                    </div>
                </div>
                <p class="text-sm text-secondary text-center mt-4">
                    { "Supervisor manages worker lifecycle; workers handle requests" }
                </p>
            </div>

            if mesh_enabled {
            <div class="bg-secondary rounded-lg border border-default p-6">
                <div class="flex justify-between items-center mb-4">
                    <h2 class="text-lg font-semibold">{ "Mesh Status" }</h2>
                </div>
                if let Some(status) = &*mesh_status {
                    <div class="space-y-3">
                        <div class="flex justify-between">
                            <span class="text-secondary">{ "Node Type" }</span>
                            <span class={if status.is_global_node { "text-green-500 font-medium" } else { "text-yellow-500 font-medium" }}>
                                { if status.is_global_node { "Global Node" } else { "Edge Node" } }
                            </span>
                        </div>
                        <div class="flex justify-between gap-3">
                            <span class="text-secondary shrink-0">{ "Node ID" }</span>
                            <span class="text-primary font-medium break-all text-right min-w-0">
                                { status.node_id.as_deref().unwrap_or("N/A") }
                            </span>
                        </div>
                        <div class="flex justify-between">
                            <span class="text-secondary">{ "Connected Peers" }</span>
                            <span class="text-primary font-medium">{ status.connected_peers }</span>
                        </div>
                        <div class="flex justify-between">
                            <span class="text-secondary">{ "Global Nodes" }</span>
                            <span class="text-primary font-medium">{ status.global_nodes }</span>
                        </div>
                        <div class="flex justify-between">
                            <span class="text-secondary">{ "Edge Nodes" }</span>
                            <span class="text-primary font-medium">{ status.edge_nodes }</span>
                        </div>
                        <div class="border-t border-default pt-3 mt-3">
                            <h3 class="text-base font-semibold mb-2">{ "Genesis Key Status" }</h3>
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "Genesis Key Configured" }</span>
                                <span class={if status.genesis_key_configured { "text-green-500 font-medium" } else { "text-red-500 font-medium" }}>
                                    { if status.genesis_key_configured { "Yes" } else { "No" } }
                                </span>
                            </div>
                            <div class="flex justify-between">
                                <span class="text-secondary">{ "Signing Key Derived" }</span>
                                <span class={if status.signing_key_derived { "text-green-500 font-medium" } else { "text-red-500 font-medium" }}>
                                    { if status.signing_key_derived { "Yes" } else { "No" } }
                                </span>
                            </div>
                            if let Some(ref fp) = status.genesis_public_key_fingerprint {
                                <div class="flex justify-between gap-3">
                                    <span class="text-secondary shrink-0">{ "Genesis Public Key" }</span>
                                    <span class="text-primary font-mono text-sm break-all text-right min-w-0">{ fp }</span>
                                </div>
                            }
                            if let Some(ref pk) = status.signing_public_key {
                                <div class="flex justify-between gap-3">
                                    <span class="text-secondary shrink-0">{ "Signing Public Key" }</span>
                                    // `min-w-0` is required alongside `truncate`: a flex
                                    // child defaults to `min-width:auto`, so without it
                                    // the item refuses to shrink and the ellipsis never
                                    // engages — the row just overflows instead.
                                    <span class="text-primary font-mono text-sm truncate max-w-xs min-w-0">{ pk }</span>
                                </div>
                            }
                        </div>
                        if !status.is_global_node && !status.signing_key_derived {
                            <div class="mt-4 pt-3 border-t border-default">
                                <button
                                    onclick={show_genesis_modal_button.clone().unwrap_or_default()}
                                    class="px-4 py-2 bg-action-600 hover:bg-action-700 text-white rounded-lg transition-colors"
                                >
                                    { "Provide Genesis Key" }
                                </button>
                                <p class="text-sm text-secondary mt-2">
                                    { "Provide a genesis key to become a global node and enable tier key encryption." }
                                </p>
                            </div>
                        }
                    </div>
                } else if *mesh_failed {
                    // Previously this fell through to the loading skeleton
                    // forever, so a failed mesh fetch looked identical to one
                    // still in flight and the card shimmered indefinitely.
                    <div class="text-secondary text-sm">
                        { "Unable to load mesh status." }
                    </div>
                } else {
                    <div class="animate-pulse">
                        <div class="h-4 bg-tertiary rounded w-3/4 mb-2"></div>
                        <div class="h-4 bg-tertiary rounded w-1/2"></div>
                    </div>
                }
            </div>
            }

            <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
                // ── Config operations ─────────────────────────────────────
                // Backs `POST /config/reload` and `GET|PUT /config/log-level`,
                // none of which had any UI: an operator could edit
                // configuration but had no way to apply it to the running
                // process or change the log level at runtime.
                <div class="bg-secondary rounded-lg border border-default p-6">
                    <h2 class="text-lg font-semibold mb-1">{ "Configuration Operations" }</h2>
                    <p class="text-sm text-secondary mb-4">
                        { "Apply on-disk configuration to the running process, or change the runtime log level." }
                    </p>

                    <div class="flex flex-wrap items-center gap-3">
                        <button
                            onclick={on_reload_config}
                            disabled={*reloading_config}
                            class="px-4 py-2 bg-action-600 hover:bg-action-700 disabled:bg-action-600/50 text-white rounded-lg transition-colors"
                        >
                            { if *reloading_config { "Reloading…" } else { "Reload configuration" } }
                        </button>

                        <div class="flex items-center gap-2">
                            <label for="log-level-select" class="text-sm text-secondary">
                                { "Log level" }
                            </label>
                            <select
                                id="log-level-select"
                                class="px-3 py-2 bg-tertiary border border-default rounded-lg text-primary text-sm focus:outline-none focus:ring-2 focus:ring-action-500"
                                onchange={on_log_level_change}
                            >
                                { for LOG_LEVELS.iter().map(|level| html! {
                                    <option
                                        value={*level}
                                        selected={current_log_level.as_deref() == Some(*level)}
                                    >
                                        { *level }
                                    </option>
                                }) }
                            </select>
                        </div>

                        if *saving_log_level {
                            <span class="text-sm text-secondary">{ "Applying…" }</span>
                        }
                    </div>

                    <p class="text-xs text-tertiary mt-3">
                        { "A reload can legitimately decline to apply anything — with mesh enabled and mesh active the process keeps its running configuration. The result is reported verbatim below." }
                    </p>

                    if let Some(msg) = (*config_notice).clone() {
                        <div class={classes!(
                            "mt-3",
                            "p-3",
                            "rounded-lg",
                            "text-sm",
                            "border",
                            if *config_notice_is_error {
                                "bg-red-500/10 border-red-500 text-red-400"
                            } else {
                                "bg-green-500/10 border-green-500 text-green-400"
                            }
                        )}>
                            { msg }
                        </div>
                    }
                </div>

                <div class="bg-secondary rounded-lg border border-default p-6">
                    <h2 class="text-lg font-semibold mb-1">{ "WAF Policy" }</h2>
                    <p class="text-sm text-secondary mb-4">
                        { "Policy generation and ASN enforcement currently serving on this worker." }
                    </p>
                    { match &*waf_state {
                        WafState::Loaded(policy) => html! {
                            <div class="space-y-3">
                                <div class="flex justify-between gap-3">
                                    <span class="text-secondary shrink-0">{ "Policy generation" }</span>
                                    <span class="text-primary font-medium text-right min-w-0">
                                        { policy.policy_generation.map(|generation| generation.to_string()).unwrap_or_else(|| "N/A".to_string()) }
                                    </span>
                                </div>
                                <div class="flex justify-between gap-3">
                                    <span class="text-secondary shrink-0">{ "ASN enforcement" }</span>
                                    <span class={classes!("font-medium", asn_state_class(policy.asn.as_deref()))}>
                                        { policy.asn.as_deref().unwrap_or("unknown") }
                                    </span>
                                </div>
                                if let Some(source) = policy.asn_provider_database.as_deref() {
                                    <div class="flex justify-between gap-3">
                                        <span class="text-secondary shrink-0">{ "ASN provider" }</span>
                                        <span class="text-primary font-mono text-sm break-all text-right min-w-0">{ source }</span>
                                    </div>
                                }
                            </div>
                        },
                        WafState::Loading => html! {
                            <div class="text-sm text-secondary">{ "Checking…" }</div>
                        },
                        WafState::Unavailable => html! {
                            <div class="text-sm text-secondary">{ "WAF state unavailable" }</div>
                        },
                    }}
                </div>
            </div>

            if *show_genesis_modal_for_render {
                <div class="fixed inset-0 bg-black/50 flex items-center justify-center z-50">
                    <div class="bg-secondary rounded-lg border border-default p-6 max-w-md w-full mx-4">
                        <h3 class="text-lg font-semibold mb-4">{ "Provide Genesis Key" }</h3>
                        <p class="text-sm text-secondary mb-4">
                            { "Enter the genesis key (base64 encoded) to derive your node's signing key and become a global node." }
                        </p>
                        <textarea
                            class="w-full px-3 py-2 bg-tertiary border border-default rounded-lg text-primary font-mono text-sm resize-none"
                            rows="3"
                            placeholder="Enter genesis key (base64)"
                            value={(*genesis_key_input_for_render).clone()}
                            oninput={modal_input_callback.clone().unwrap_or_default()}
                        />
                        if let Some(err) = &*derive_error {
                            <div class="mt-2 text-red-500 text-sm">{ err }</div>
                        }
                        if let Some(ref msg) = *derive_success {
                            <div class="mt-2 text-green-500 text-sm">{ msg }</div>
                        }
                        <div class="flex justify-end gap-3 mt-4">
                            <button
                                onclick={modal_cancel_callback.clone().unwrap_or_default()}
                                class="px-4 py-2 bg-tertiary hover:opacity-80 text-primary rounded-lg transition-colors"
                            >
                                { "Cancel" }
                            </button>
                            <button
                                onclick={on_provide_genesis_key}
                                disabled={*deriving_key || genesis_key_input_for_disable.as_ref().map(|h| h.is_empty()).unwrap_or(false)}
                                class="px-4 py-2 bg-action-600 hover:bg-action-700 disabled:bg-action-600/50 text-white rounded-lg transition-colors"
                            >
                                { if *deriving_key { "Deriving..." } else { "Derive Signing Key" } }
                            </button>
                        </div>
                    </div>
                </div>
            }
        </div>
    }
}

#[cfg(test)]
mod config_operation_tests {
    use super::*;

    /// The wire form is `{ "status": "success", "message": "Current log level: info" }`
    /// — the level is prose, not a field.
    #[test]
    fn log_level_is_parsed_from_the_message_prose() {
        assert_eq!(
            parse_log_level("Current log level: info"),
            Some("info".to_string())
        );
        assert_eq!(
            parse_log_level("Current log level: WARN"),
            Some("warn".to_string())
        );
        assert_eq!(
            parse_log_level("Current log level: error"),
            Some("error".to_string())
        );
    }

    /// A wording change upstream must degrade to "unknown" rather than
    /// pre-selecting the wrong level in the dropdown.
    #[test]
    fn unrecognised_messages_yield_no_level() {
        assert_eq!(parse_log_level("something else entirely"), None);
        assert_eq!(parse_log_level(""), None);
        // A level-looking word mid-sentence is not a selection.
        assert_eq!(parse_log_level("failed to read info store"), None);
    }

    #[test]
    fn every_offered_level_is_one_the_backend_accepts() {
        // `set_log_level` 400s on anything outside this set.
        assert_eq!(LOG_LEVELS.len(), 5);
        for level in LOG_LEVELS {
            assert!(parse_log_level(&format!("Current log level: {}", level)).is_some());
        }
    }
}
