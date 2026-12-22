import init, * as bindings from '/admin-ui-c5c864b7672d6710.js';
const wasm = await init({ module_or_path: '/admin-ui-c5c864b7672d6710_bg.wasm' });


window.wasmBindings = bindings;


dispatchEvent(new CustomEvent("TrunkApplicationStarted", {detail: {wasm}}));

