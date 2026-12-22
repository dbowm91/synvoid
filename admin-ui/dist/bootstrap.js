import init, * as bindings from '/admin-ui-861339904b502616.js';

window.wasmBindings = bindings;

let wasm;
try {

    wasm = await init({ module_or_path: '/admin-ui-a54e4e5330ad2f37_bg.wasm' });
} catch (error) {
    dispatchEvent(new CustomEvent("TrunkApplicationStartupFailed", {detail: {error}}));
    throw error;
}


dispatchEvent(new CustomEvent("TrunkApplicationStarted", {detail: {wasm}}));

