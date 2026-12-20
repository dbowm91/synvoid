import init, * as bindings from '/admin-ui-56e656150a50159d.js';
const wasm = await init({ module_or_path: '/admin-ui-56e656150a50159d_bg.wasm' });


window.wasmBindings = bindings;


dispatchEvent(new CustomEvent("TrunkApplicationStarted", {detail: {wasm}}));

