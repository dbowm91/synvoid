//! Settings panels for `/config/defaults/*` and related config-only admin APIs.

use crate::components::forms::{Input, Select};
use crate::components::skeleton::LoadingSpinner;
use crate::components::{toast_error, toast_success};
fn restart_badge() -> Html {
    html! {
        <span class="ml-2 inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-medium bg-yellow-500/20 text-yellow-400 border border-yellow-500/30">
            { "Requires restart" }
        </span>
    }
}

fn parse_u32(raw: &str, label: &str) -> Result<u32, String> {
    raw.trim()
        .parse()
        .map_err(|_| format!("{} must be a whole number", label))
}

fn parse_u64(raw: &str, label: &str) -> Result<u64, String> {
    raw.trim()
        .parse()
        .map_err(|_| format!("{} must be a whole number", label))
}

fn parse_u8(raw: &str, label: &str, min: u8, max: u8) -> Result<u8, String> {
    match raw.trim().parse::<u8>() {
        Ok(v) if v >= min && v <= max => Ok(v),
        Ok(v) => Err(format!(
            "{} must be between {} and {} (got {})",
            label, min, max, v
        )),
        Err(_) => Err(format!("{} must be a whole number", label)),
    }
}
use crate::services::ApiService;
use wasm_bindgen::JsCast;
use yew::prelude::*;

const DEFAULTS_SLUGS: &[(&str, &str)] = &[
    ("honeypot", "Honeypot defaults"),
    ("honeypot-probe", "Honeypot probe defaults"),
    ("blocked", "Blocked defaults"),
    ("suspicious-words", "Suspicious words defaults"),
    ("upstream-errors", "Upstream error defaults"),
    ("error-pages", "Error page defaults"),
    ("auth", "Auth defaults"),
    ("worker-pool", "Worker pool defaults"),
    ("persistence", "Persistence defaults"),
    ("tarpit", "Tarpit defaults"),
    ("upload", "Upload defaults"),
    ("traffic-shaping", "Traffic shaping defaults"),
    ("asn-scraping", "ASN scraping defaults"),
];

#[derive(Properties, PartialEq)]
pub struct DefaultsJsonEditorProps {
    pub slug: String,
    pub title: String,
}

#[function_component]
pub fn DefaultsJsonEditor(props: &DefaultsJsonEditorProps) -> Html {
    let loading = use_state(|| true);
    let saving = use_state(|| false);
    let body = use_state(String::new);
    let baseline = use_state(String::new);

    {
        let loading = loading.clone();
        let body = body.clone();
        let baseline = baseline.clone();
        let slug = props.slug.clone();
        let title = props.title.clone();
        use_effect_with((slug.clone(), title.clone()), move |(slug, title)| {
            let loading = loading.clone();
            let body = body.clone();
            let baseline = baseline.clone();
            let slug = slug.clone();
            let title = title.clone();
            wasm_bindgen_futures::spawn_local(async move {
                loading.set(true);
                let api = ApiService::new();
                match api.get_config_defaults(&slug).await {
                    Ok(v) => {
                        let cfg = v.get("config").cloned().unwrap_or(v);
                        let pretty = serde_json::to_string_pretty(&cfg).unwrap_or_default();
                        body.set(pretty.clone());
                        baseline.set(pretty);
                    }
                    Err(e) => toast_error(&format!("{}: {}", title, e)),
                }
                loading.set(false);
            });
            || {}
        });
    }

    if *loading {
        return html! { <LoadingSpinner /> };
    }

    let is_dirty = *body != *baseline;
    let on_save = {
        let saving = saving.clone();
        let body = body.clone();
        let baseline = baseline.clone();
        let slug = props.slug.clone();
        let title = props.title.clone();
        Callback::from(move |_| {
            let body_text = (*body).clone();
            let parsed: serde_json::Value = match serde_json::from_str(&body_text) {
                Ok(v) => v,
                Err(e) => {
                    toast_error(&format!("Invalid JSON: {}", e));
                    return;
                }
            };
            let payload = serde_json::json!({ "config": parsed });
            let saving = saving.clone();
            let baseline = baseline.clone();
            let slug = slug.clone();
            let title = title.clone();
            saving.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                match ApiService::new()
                    .update_config_defaults(&slug, &payload)
                    .await
                {
                    Ok(r) => {
                        baseline.set(body_text);
                        if r.message.is_empty() {
                            toast_success(&format!("{} saved", title));
                        } else {
                            toast_success(&r.message);
                        }
                    }
                    Err(e) => toast_error(&format!("Save failed: {}", e)),
                }
                saving.set(false);
            });
        })
    };

    html! {
        <div class="space-y-4">
            <p class="text-sm text-secondary">
                { "Edits persist to main.toml via the dedicated defaults API. Review JSON carefully before saving." }
            </p>
            <textarea
                class="w-full min-h-[16rem] font-mono text-sm bg-tertiary border border-default rounded-lg p-3 text-primary"
                value={(*body).clone()}
                oninput={{
                    let body = body.clone();
                    Callback::from(move |e: InputEvent| {
                        if let Some(t) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlTextAreaElement>().ok()) {
                            body.set(t.value());
                        }
                    })
                }}
            />
            <div class="flex justify-end">
                <button
                    onclick={on_save}
                    disabled={*saving || !is_dirty}
                    class="px-4 py-2 bg-action-600 text-white rounded-lg hover:bg-action-700 disabled:opacity-50"
                >
                    { if *saving { "Saving…" } else { "Save JSON" } }
                </button>
            </div>
        </div>
    }
}

#[function_component]
pub fn DefaultsHubSection() -> Html {
    let selected = use_state(|| DEFAULTS_SLUGS[0].0.to_string());
    let title = DEFAULTS_SLUGS
        .iter()
        .find(|(s, _)| *s == *selected)
        .map(|(_, l)| *l)
        .unwrap_or("Defaults");

    html! {
        <div class="space-y-4">
            <p class="text-sm text-secondary">
                { "Per-slug defaults under [defaults.*] in main.toml. CSS/PoW machinery lives under Challenges." }
            </p>
            <div class="flex flex-wrap gap-2">
                { for DEFAULTS_SLUGS.iter().map(|(slug, label)| {
                    let slug = slug.to_string();
                    let selected = selected.clone();
                    let active = *selected == slug;
                    html! {
                        <button
                            type="button"
                            onclick={Callback::from(move |_| selected.set(slug.clone()))}
                            class={if active {
                                "px-3 py-1.5 rounded-lg bg-action-600 text-white text-sm"
                            } else {
                                "px-3 py-1.5 rounded-lg bg-tertiary border border-default text-sm hover:opacity-80"
                            }}
                        >
                            { *label }
                        </button>
                    }
                }) }
            </div>
            <DefaultsJsonEditor slug={(*selected).clone()} title={title.to_string()} />
        </div>
    }
}

#[function_component]
pub fn ChallengeDefaultsSection() -> Html {
    let loading = use_state(|| true);
    let saving = use_state(|| false);

    // CSS challenge
    let css_enabled = use_state(|| true);
    let invalid_min = use_state(|| "80".to_string());
    let invalid_max = use_state(|| "120".to_string());
    let valid_count = use_state(|| "3".to_string());
    let asset_path = use_state(|| "/_waf_assets".to_string());
    let css_window = use_state(|| "300".to_string());
    let verification_window = use_state(|| "30".to_string());
    let css_block_enabled = use_state(|| true);
    let css_ban_duration = use_state(|| "24h".to_string());
    let exempt_paths = use_state(|| "/_waf_css_challenge\n/_waf_assets".to_string());

    // PoW
    let pow_enabled = use_state(|| true);
    let pow_difficulty = use_state(|| "6".to_string());
    let pow_adaptive = use_state(|| true);
    let pow_max_difficulty = use_state(|| "12".to_string());
    let pow_timeout = use_state(|| "60".to_string());
    let pow_window = use_state(|| "300".to_string());
    let pow_prefer_wasm = use_state(|| true);
    let pow_block_enabled = use_state(|| true);
    let pow_ban_duration = use_state(|| "1h".to_string());

    let priority = use_state(|| "pow_then_css".to_string());

    use_effect_with((), {
        let loading = loading.clone();
        let css_enabled = css_enabled.clone();
        let invalid_min = invalid_min.clone();
        let invalid_max = invalid_max.clone();
        let valid_count = valid_count.clone();
        let asset_path = asset_path.clone();
        let css_window = css_window.clone();
        let verification_window = verification_window.clone();
        let css_block_enabled = css_block_enabled.clone();
        let css_ban_duration = css_ban_duration.clone();
        let exempt_paths = exempt_paths.clone();
        let pow_enabled = pow_enabled.clone();
        let pow_difficulty = pow_difficulty.clone();
        let pow_adaptive = pow_adaptive.clone();
        let pow_max_difficulty = pow_max_difficulty.clone();
        let pow_timeout = pow_timeout.clone();
        let pow_window = pow_window.clone();
        let pow_prefer_wasm = pow_prefer_wasm.clone();
        let pow_block_enabled = pow_block_enabled.clone();
        let pow_ban_duration = pow_ban_duration.clone();
        let priority = priority.clone();
        move |_| {
            wasm_bindgen_futures::spawn_local(async move {
                let api = ApiService::new();
                if let Ok(data) = api.get_config_defaults("css-challenge").await {
                    if let Some(c) = data.get("config") {
                        if let Some(v) = c.get("enabled").and_then(|v| v.as_bool()) {
                            css_enabled.set(v);
                        }
                        if let Some(v) = c.get("invalid_count_min").and_then(|v| v.as_u64()) {
                            invalid_min.set(v.to_string());
                        }
                        if let Some(v) = c.get("invalid_count_max").and_then(|v| v.as_u64()) {
                            invalid_max.set(v.to_string());
                        }
                        if let Some(v) = c.get("valid_count").and_then(|v| v.as_u64()) {
                            valid_count.set(v.to_string());
                        }
                        if let Some(v) = c.get("asset_path").and_then(|v| v.as_str()) {
                            asset_path.set(v.to_string());
                        }
                        if let Some(v) = c.get("challenge_window_secs").and_then(|v| v.as_u64()) {
                            css_window.set(v.to_string());
                        }
                        if let Some(v) = c.get("verification_window_secs").and_then(|v| v.as_u64())
                        {
                            verification_window.set(v.to_string());
                        }
                        if let Some(block) = c.get("block") {
                            if let Some(v) = block.get("enabled").and_then(|v| v.as_bool()) {
                                css_block_enabled.set(v);
                            }
                            if let Some(v) = block.get("ban_duration").and_then(|v| v.as_str()) {
                                css_ban_duration.set(v.to_string());
                            }
                        }
                        if let Some(paths) = c.get("exempt_paths").and_then(|v| v.as_array()) {
                            let joined = paths
                                .iter()
                                .filter_map(|p| p.as_str())
                                .collect::<Vec<_>>()
                                .join("\n");
                            exempt_paths.set(joined);
                        }
                    }
                }
                if let Ok(data) = api.get_config_defaults("pow-challenge").await {
                    if let Some(c) = data.get("config") {
                        if let Some(v) = c.get("enabled").and_then(|v| v.as_bool()) {
                            pow_enabled.set(v);
                        }
                        if let Some(v) = c.get("difficulty").and_then(|v| v.as_u64()) {
                            pow_difficulty.set(v.to_string());
                        }
                        if let Some(v) = c.get("adaptive_difficulty").and_then(|v| v.as_bool()) {
                            pow_adaptive.set(v);
                        }
                        if let Some(v) = c.get("max_difficulty").and_then(|v| v.as_u64()) {
                            pow_max_difficulty.set(v.to_string());
                        }
                        if let Some(v) = c.get("timeout_secs").and_then(|v| v.as_u64()) {
                            pow_timeout.set(v.to_string());
                        }
                        if let Some(v) = c.get("window_secs").and_then(|v| v.as_u64()) {
                            pow_window.set(v.to_string());
                        }
                        if let Some(v) = c.get("prefer_wasm").and_then(|v| v.as_bool()) {
                            pow_prefer_wasm.set(v);
                        }
                        if let Some(block) = c.get("block") {
                            if let Some(v) = block.get("enabled").and_then(|v| v.as_bool()) {
                                pow_block_enabled.set(v);
                            }
                            if let Some(v) = block.get("ban_duration").and_then(|v| v.as_str()) {
                                pow_ban_duration.set(v.to_string());
                            }
                        }
                    }
                }
                if let Ok(data) = api.get_config_defaults("challenge").await {
                    if let Some(p) = data
                        .get("config")
                        .and_then(|c| c.get("priority"))
                        .and_then(|v| v.as_str())
                    {
                        priority.set(p.to_string());
                    }
                }
                loading.set(false);
            });
            || {}
        }
    });

    if *loading {
        return html! { <LoadingSpinner /> };
    }

    let priority_options = vec![
        ("pow_then_css".to_string(), "PoW then CSS".to_string()),
        ("css_then_pow".to_string(), "CSS then PoW".to_string()),
        ("pow_only".to_string(), "PoW only".to_string()),
        ("css_only".to_string(), "CSS only".to_string()),
    ];

    let on_save = {
        let saving = saving.clone();
        let css_enabled = css_enabled.clone();
        let invalid_min = invalid_min.clone();
        let invalid_max = invalid_max.clone();
        let valid_count = valid_count.clone();
        let asset_path = asset_path.clone();
        let css_window = css_window.clone();
        let verification_window = verification_window.clone();
        let css_block_enabled = css_block_enabled.clone();
        let css_ban_duration = css_ban_duration.clone();
        let exempt_paths = exempt_paths.clone();
        let pow_enabled = pow_enabled.clone();
        let pow_difficulty = pow_difficulty.clone();
        let pow_adaptive = pow_adaptive.clone();
        let pow_max_difficulty = pow_max_difficulty.clone();
        let pow_timeout = pow_timeout.clone();
        let pow_window = pow_window.clone();
        let pow_prefer_wasm = pow_prefer_wasm.clone();
        let pow_block_enabled = pow_block_enabled.clone();
        let pow_ban_duration = pow_ban_duration.clone();
        let priority = priority.clone();
        Callback::from(move |_| {
            let paths: Vec<String> = (*exempt_paths)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(ToString::to_string)
                .collect();
            let css_body = match (
                parse_u32(&(*invalid_min), "CSS invalid min"),
                parse_u32(&(*invalid_max), "CSS invalid max"),
                parse_u32(&(*valid_count), "CSS valid count"),
                parse_u64(&(*css_window), "CSS window (secs)"),
                parse_u32(&(*verification_window), "Verification window (secs)"),
            ) {
                (Ok(a), Ok(b), Ok(c), Ok(d), Ok(e)) => serde_json::json!({
                    "config": {
                        "enabled": *css_enabled,
                        "invalid_count_min": a,
                        "invalid_count_max": b,
                        "valid_count": c,
                        "asset_path": (*asset_path).clone(),
                        "challenge_window_secs": d,
                        "verification_window_secs": e,
                        "block": {
                            "enabled": *css_block_enabled,
                            "ban_duration": (*css_ban_duration).clone(),
                        },
                        "exempt_paths": paths,
                    }
                }),
                (Err(m), _, _, _, _)
                | (_, Err(m), _, _, _)
                | (_, _, Err(m), _, _)
                | (_, _, _, Err(m), _)
                | (_, _, _, _, Err(m)) => {
                    toast_error(&m);
                    return;
                }
            };
            let pow_body = match (
                parse_u8(&(*pow_difficulty), "PoW difficulty", 1, 32),
                parse_u8(&(*pow_max_difficulty), "PoW max difficulty", 1, 32),
                parse_u64(&(*pow_timeout), "PoW timeout (secs)"),
                parse_u64(&(*pow_window), "PoW window (secs)"),
            ) {
                (Ok(a), Ok(b), Ok(c), Ok(d)) => serde_json::json!({
                    "config": {
                        "enabled": *pow_enabled,
                        "difficulty": a,
                        "adaptive_difficulty": *pow_adaptive,
                        "max_difficulty": b,
                        "timeout_secs": c,
                        "window_secs": d,
                        "prefer_wasm": *pow_prefer_wasm,
                        "block": {
                            "enabled": *pow_block_enabled,
                            "ban_duration": (*pow_ban_duration).clone(),
                        },
                    }
                }),
                (Err(m), _, _, _) | (_, Err(m), _, _) | (_, _, Err(m), _) | (_, _, _, Err(m)) => {
                    toast_error(&m);
                    return;
                }
            };
            let order_body = serde_json::json!({
                "config": { "priority": (*priority).clone() }
            });
            let saving = saving.clone();
            saving.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                let api = ApiService::new();
                let r1 = api.update_config_defaults("css-challenge", &css_body).await;
                let r2 = api.update_config_defaults("pow-challenge", &pow_body).await;
                let r3 = api.update_config_defaults("challenge", &order_body).await;
                match (r1, r2, r3) {
                    (Ok(_), Ok(_), Ok(_)) => toast_success("Challenge defaults saved"),
                    (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                        toast_error(&format!("Save failed: {}", e));
                    }
                }
                saving.set(false);
            });
        })
    };

    html! {
        <div class="space-y-8">
            <section class="space-y-4">
                <h3 class="text-base font-semibold">{ "CSS-only challenge (global defaults)" }{ restart_badge() }</h3>
                <p class="text-sm text-secondary">
                    { "Controls the CSS asset gate under [defaults.css_challenge]. Distinct from the CSS honeypot toggle in Bot Defaults." }
                </p>
                <div class="flex items-center justify-between py-2">
                    <p class="text-primary font-medium">{ "Enable CSS challenge" }</p>
                    <button
                        type="button"
                        onclick={{
                            let css_enabled = css_enabled.clone();
                            Callback::from(move |_| css_enabled.set(!*css_enabled))
                        }}
                        role="switch"
                        aria-checked={if *css_enabled { "true" } else { "false" }}
                        class={format!("relative w-10 h-6 rounded-full expand-hit {}", if *css_enabled { "bg-action-600" } else { "bg-tertiary border border-default" })}
                    >
                        <span class={format!("absolute top-1 left-1 w-4 h-4 bg-white rounded-full transition-transform {}", if *css_enabled { "translate-x-5" } else { "translate-x-0" })} />
                    </button>
                </div>
                <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <Input label={"Invalid decoy min".to_string()} name={"css_inv_min".to_string()} input_type={"number".to_string()} value={(*invalid_min).clone()} on_change={Callback::from(move |v| invalid_min.set(v))} />
                    <Input label={"Invalid decoy max".to_string()} name={"css_inv_max".to_string()} input_type={"number".to_string()} value={(*invalid_max).clone()} on_change={Callback::from(move |v| invalid_max.set(v))} />
                    <Input label={"Valid asset count".to_string()} name={"css_valid".to_string()} input_type={"number".to_string()} value={(*valid_count).clone()} on_change={Callback::from(move |v| valid_count.set(v))} />
                </div>
                <Input label={"Asset path prefix".to_string()} name={"css_asset_path".to_string()} value={(*asset_path).clone()} on_change={Callback::from(move |v| asset_path.set(v))} />
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <Input label={"Challenge window (secs)".to_string()} name={"css_window".to_string()} input_type={"number".to_string()} value={(*css_window).clone()} on_change={Callback::from(move |v| css_window.set(v))} />
                    <Input label={"Verification window (secs)".to_string()} name={"css_verify".to_string()} input_type={"number".to_string()} value={(*verification_window).clone()} on_change={Callback::from(move |v| verification_window.set(v))} />
                </div>
                <label class="block text-sm font-medium text-primary">{ "Exempt paths (one per line)" }</label>
                <textarea
                    class="w-full min-h-[5rem] font-mono text-sm bg-tertiary border border-default rounded-lg p-3"
                    value={(*exempt_paths).clone()}
                    oninput={Callback::from(move |e: InputEvent| {
                        if let Some(t) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlTextAreaElement>().ok()) {
                            exempt_paths.set(t.value());
                        }
                    })}
                />
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div class="flex items-center gap-2 text-sm">
                        <input type="checkbox" checked={*css_block_enabled} onchange={Callback::from({
                            let css_block_enabled = css_block_enabled.clone();
                            move |e: Event| {
                                if let Some(t) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok()) {
                                    css_block_enabled.set(t.checked());
                                }
                            }
                        })} />
                        { "Block clients that fail CSS verification" }
                    </div>
                    <Input label={"CSS ban duration".to_string()} name={"css_ban".to_string()} value={(*css_ban_duration).clone()} on_change={Callback::from(move |v| css_ban_duration.set(v))} />
                </div>
            </section>

            <section class="space-y-4 pt-4 border-t border-default">
                <h3 class="text-base font-semibold">{ "Proof-of-work challenge defaults" }{ restart_badge() }</h3>
                <div class="flex items-center justify-between py-2">
                    <p class="text-primary font-medium">{ "Enable PoW challenge" }</p>
                    <button
                        type="button"
                        onclick={{
                            let pow_enabled = pow_enabled.clone();
                            Callback::from(move |_| pow_enabled.set(!*pow_enabled))
                        }}
                        role="switch"
                        aria-checked={if *pow_enabled { "true" } else { "false" }}
                        class={format!("relative w-10 h-6 rounded-full expand-hit {}", if *pow_enabled { "bg-action-600" } else { "bg-tertiary border border-default" })}
                    >
                        <span class={format!("absolute top-1 left-1 w-4 h-4 bg-white rounded-full transition-transform {}", if *pow_enabled { "translate-x-5" } else { "translate-x-0" })} />
                    </button>
                </div>
                <div class="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <Input label={"Difficulty".to_string()} name={"pow_diff".to_string()} input_type={"number".to_string()} value={(*pow_difficulty).clone()} on_change={Callback::from(move |v| pow_difficulty.set(v))} />
                    <Input label={"Max difficulty".to_string()} name={"pow_max".to_string()} input_type={"number".to_string()} value={(*pow_max_difficulty).clone()} on_change={Callback::from(move |v| pow_max_difficulty.set(v))} />
                    <Input label={"Timeout (secs)".to_string()} name={"pow_timeout".to_string()} input_type={"number".to_string()} value={(*pow_timeout).clone()} on_change={Callback::from(move |v| pow_timeout.set(v))} />
                </div>
                <Input label={"Window (secs)".to_string()} name={"pow_window".to_string()} input_type={"number".to_string()} value={(*pow_window).clone()} on_change={Callback::from(move |v| pow_window.set(v))} />
                <label class="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={*pow_adaptive} onchange={Callback::from({
                        let pow_adaptive = pow_adaptive.clone();
                        move |e: Event| {
                            if let Some(t) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok()) {
                                pow_adaptive.set(t.checked());
                            }
                        }
                    })} />
                    { "Adaptive difficulty" }
                </label>
                <label class="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={*pow_prefer_wasm} onchange={Callback::from({
                        let pow_prefer_wasm = pow_prefer_wasm.clone();
                        move |e: Event| {
                            if let Some(t) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok()) {
                                pow_prefer_wasm.set(t.checked());
                            }
                        }
                    })} />
                    { "Prefer WASM solver in browser" }
                </label>
                <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <label class="flex items-center gap-2 text-sm">
                        <input type="checkbox" checked={*pow_block_enabled} onchange={Callback::from({
                            let pow_block_enabled = pow_block_enabled.clone();
                            move |e: Event| {
                                if let Some(t) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlInputElement>().ok()) {
                                    pow_block_enabled.set(t.checked());
                                }
                            }
                        })} />
                        { "Block on PoW failure" }
                    </label>
                    <Input label={"PoW ban duration".to_string()} name={"pow_ban".to_string()} value={(*pow_ban_duration).clone()} on_change={Callback::from(move |v| pow_ban_duration.set(v))} />
                </div>
            </section>

            <section class="space-y-4 pt-4 border-t border-default">
                <h3 class="text-base font-semibold">{ "Challenge order" }</h3>
                <Select
                    label={"When both challenges are enabled".to_string()}
                    name={"challenge_priority".to_string()}
                    value={(*priority).clone()}
                    options={priority_options}
                    on_change={Callback::from(move |v| priority.set(v))}
                />
            </section>

            <div class="flex justify-end">
                <button onclick={on_save} disabled={*saving} class="px-4 py-2 bg-action-600 text-white rounded-lg hover:bg-action-700 disabled:opacity-50">
                    { if *saving { "Saving…" } else { "Save challenge defaults" } }
                </button>
            </div>
        </div>
    }
}

#[derive(Properties, PartialEq)]
pub struct DedicatedConfigJsonSectionProps {
    /// `static`, `tokio`, or `threat-level`
    pub dedicated: &'static str,
    pub title: String,
}

#[function_component]
pub fn DedicatedConfigJsonSection(props: &DedicatedConfigJsonSectionProps) -> Html {
    let loading = use_state(|| true);
    let saving = use_state(|| false);
    let body = use_state(String::new);
    let baseline = use_state(String::new);
    {
        let loading = loading.clone();
        let body = body.clone();
        let baseline = baseline.clone();
        let title = props.title.clone();
        let dedicated = props.dedicated.to_string();
        use_effect_with(dedicated.clone(), move |dedicated| {
            let loading = loading.clone();
            let body = body.clone();
            let baseline = baseline.clone();
            let dedicated = dedicated.clone();
            wasm_bindgen_futures::spawn_local(async move {
                loading.set(true);
                let api = ApiService::new();
                let result = match dedicated.as_str() {
                    "static" => api.get_static_config().await,
                    "tokio" => api.get_tokio_config().await,
                    "threat-level" => api.get_threat_level_config().await,
                    _ => Err(crate::services::api::ApiError {
                        status: 0,
                        message: "Unknown config section".to_string(),
                    }),
                };
                match result {
                    Ok(v) => {
                        let cfg = v.get("config").cloned().unwrap_or(v);
                        let pretty = serde_json::to_string_pretty(&cfg).unwrap_or_default();
                        body.set(pretty.clone());
                        baseline.set(pretty);
                    }
                    Err(e) => toast_error(&format!("{}: {}", title, e)),
                }
                loading.set(false);
            });
            || {}
        });
    }

    if *loading {
        return html! { <LoadingSpinner /> };
    }

    let is_dirty = *body != *baseline;
    let title = props.title.clone();
    let on_save = {
        let saving = saving.clone();
        let body = body.clone();
        let baseline = baseline.clone();
        let dedicated = props.dedicated;
        Callback::from(move |_| {
            let parsed: serde_json::Value = match serde_json::from_str(&body) {
                Ok(v) => v,
                Err(e) => {
                    toast_error(&format!("Invalid JSON: {}", e));
                    return;
                }
            };
            let payload = serde_json::json!({ "config": parsed });
            let saving = saving.clone();
            let baseline = baseline.clone();
            let body = body.clone();
            let title = title.clone();
            saving.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                let api = ApiService::new();
                let result = match dedicated {
                    "static" => api.update_static_config(&payload).await,
                    "tokio" => api.update_tokio_config(&payload).await,
                    "threat-level" => api.update_threat_level_config(&payload).await,
                    _ => Err(crate::services::api::ApiError {
                        status: 0,
                        message: "Unknown config section".to_string(),
                    }),
                };
                match result {
                    Ok(r) => {
                        let pretty = serde_json::to_string_pretty(&parsed)
                            .unwrap_or_else(|_| body.to_string());
                        baseline.set(pretty);
                        if r.message.is_empty() {
                            toast_success(&format!("{} saved", title));
                        } else {
                            toast_success(&r.message);
                        }
                    }
                    Err(e) => toast_error(&format!("Save failed: {}", e)),
                }
                saving.set(false);
            });
        })
    };

    html! {
        <div class="space-y-4">
            <p class="text-sm text-secondary">
                { "Persisted via the dedicated admin API for this section." }{ restart_badge() }
            </p>
            <textarea
                class="w-full min-h-[16rem] font-mono text-sm bg-tertiary border border-default rounded-lg p-3 text-primary"
                value={(*body).clone()}
                oninput={{
                    let body = body.clone();
                    Callback::from(move |e: InputEvent| {
                        if let Some(t) = e.target().and_then(|t| t.dyn_into::<web_sys::HtmlTextAreaElement>().ok()) {
                            body.set(t.value());
                        }
                    })
                }}
            />
            <div class="flex justify-end">
                <button
                    onclick={on_save}
                    disabled={*saving || !is_dirty}
                    class="px-4 py-2 bg-action-600 text-white rounded-lg hover:bg-action-700 disabled:opacity-50"
                >
                    { if *saving { "Saving…" } else { "Save JSON" } }
                </button>
            </div>
        </div>
    }
}
