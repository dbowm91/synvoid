import init, * as bindings from '/admin-ui-874682ab8af28835.js';
const wasm = await init({ module_or_path: '/admin-ui-874682ab8af28835_bg.wasm' });


window.wasmBindings = bindings;


dispatchEvent(new CustomEvent("TrunkApplicationStarted", {detail: {wasm}}));

