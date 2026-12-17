import init, * as bindings from '/admin-ui-1e12c4aa4fa652a2.js';
const wasm = await init({ module_or_path: '/admin-ui-1e12c4aa4fa652a2_bg.wasm' });


window.wasmBindings = bindings;


dispatchEvent(new CustomEvent("TrunkApplicationStarted", {detail: {wasm}}));

