import init, * as bindings from '/admin-ui-b6466f9b4212fa45.js';
const wasm = await init({ module_or_path: '/admin-ui-b6466f9b4212fa45_bg.wasm' });


window.wasmBindings = bindings;


dispatchEvent(new CustomEvent("TrunkApplicationStarted", {detail: {wasm}}));

