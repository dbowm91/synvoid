use crate::components::skeleton::LoadingSpinner;
use crate::components::{toast_error, toast_success};
use crate::services::ApiService;
use yew::prelude::*;

#[function_component]
pub fn ConfigHistorySection() -> Html {
    let loading = use_state(|| true);
    let versions = use_state(|| Vec::<serde_json::Value>::new());
    let busy_id = use_state(|| None::<String>);

    let refresh = {
        let loading = loading.clone();
        let versions = versions.clone();
        Callback::from(move |_| {
            let loading = loading.clone();
            let versions = versions.clone();
            loading.set(true);
            wasm_bindgen_futures::spawn_local(async move {
                match ApiService::new().list_config_versions().await {
                    Ok(v) => {
                        let list = v
                            .get("versions")
                            .and_then(|a| a.as_array())
                            .cloned()
                            .unwrap_or_default();
                        versions.set(list);
                    }
                    Err(e) => toast_error(&format!("Config versions: {}", e)),
                }
                loading.set(false);
            });
        })
    };

    use_effect_with((), {
        let refresh = refresh.clone();
        move |_| {
            refresh.emit(());
            || {}
        }
    });

    let on_rollback = {
        let busy_id = busy_id.clone();
        let refresh = refresh.clone();
        Callback::from(move |id: String| {
            let busy_id = busy_id.clone();
            let refresh = refresh.clone();
            busy_id.set(Some(id.clone()));
            wasm_bindgen_futures::spawn_local(async move {
                match ApiService::new().rollback_config_version(&id).await {
                    Ok(r) => {
                        toast_success(if r.message.is_empty() {
                            "Configuration rolled back"
                        } else {
                            &r.message
                        });
                        refresh.emit(());
                    }
                    Err(e) => toast_error(&format!("Rollback failed: {}", e)),
                }
                busy_id.set(None);
            });
        })
    };

    html! {
        <div class="space-y-4">
            <p class="text-sm text-secondary">
                { "Snapshots taken before admin config writes. Rollback restores main.toml from a snapshot." }
            </p>
            <button
                type="button"
                onclick={refresh.reform(|_| ())}
                class="px-3 py-1.5 rounded-lg bg-tertiary border border-default text-sm"
                disabled={*loading}
            >
                { "Refresh" }
            </button>
            if *loading {
                <LoadingSpinner />
            } else if versions.is_empty() {
                <p class="text-secondary text-sm">{ "No snapshots yet." }</p>
            } else {
                <ul class="divide-y divide-default border border-default rounded-lg">
                    { for versions.iter().map(|v| {
                        let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                        let label = v
                            .get("description")
                            .and_then(|x| x.as_str())
                            .unwrap_or("snapshot");
                        let created = v
                            .get("timestamp")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string();
                        let id_for_btn = id.clone();
                        let id_display = id.clone();
                        let on_rollback = on_rollback.clone();
                        let rolling = busy_id.as_ref().is_some_and(|b| b == &id);
                        html! {
                            <li class="flex items-center justify-between gap-3 px-4 py-3 text-sm">
                                <div>
                                    <span class="font-mono text-primary">{ id_display }</span>
                                    <span class="text-secondary ml-2">{ label }</span>
                                    if !created.is_empty() {
                                        <span class="text-secondary ml-2">{ created }</span>
                                    }
                                </div>
                                <button
                                    type="button"
                                    disabled={id.is_empty() || rolling}
                                    onclick={Callback::from(move |_| on_rollback.emit(id_for_btn.clone()))}
                                    class="px-2 py-1 rounded bg-tertiary hover:opacity-80 disabled:opacity-50"
                                >
                                    { if rolling { "Rolling back…" } else { "Rollback" } }
                                </button>
                            </li>
                        }
                    }) }
                </ul>
            }
        </div>
    }
}
