import init, * as bindings from '/admin-ui-ab3b4bd43cc5ccc1.js';

window.wasmBindings = bindings;

let wasm;
try {

    wasm = await init({ module_or_path: '/admin-ui-f09e6165778521b1_bg.wasm' });
} catch (error) {
    dispatchEvent(new CustomEvent("TrunkApplicationStartupFailed", {detail: {error}}));
    throw error;
}


dispatchEvent(new CustomEvent("TrunkApplicationStarted", {detail: {wasm}}));

