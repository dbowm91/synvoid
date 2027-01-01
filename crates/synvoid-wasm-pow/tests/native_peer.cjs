// Local fixture: the generated browser-target module only exchanges ephemeral
// test KEM bytes with an AWS-LC executable through pipes. No network is used.
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const wasm = require(path.resolve(process.argv[2]));
const peer = path.resolve(process.argv[3]);
const keypair = wasm.generate_ml_kem_keypair();
const publicKey = Uint8Array.from(keypair.public_key);
const secretKey = Uint8Array.from(keypair.secret_key);
assert.equal(publicKey.length, 1184);
assert.equal(secretKey.length, 64);

function encapsulate(key) {
    return spawnSync(peer, [], { input: key, maxBuffer: 4096, timeout: 5000 });
}

const result = encapsulate(publicKey);
assert.equal(result.status, 0, String(result.stderr));
assert.equal(result.stdout.length, 1088 + 32);
const ciphertext = result.stdout.subarray(0, 1088);
const nativeSecret = result.stdout.subarray(1088);
const browserSecret = Buffer.from(wasm.ml_kem_decapsulate(ciphertext, secretKey));
assert.deepEqual(browserSecret, nativeSecret);

for (const size of [0, 1183, 1185]) {
    const invalid = encapsulate(Buffer.alloc(size));
    assert.equal(invalid.status, 1);
    assert.equal(invalid.stdout.length, 0);
}

const nonCanonical = encapsulate(Buffer.alloc(1184, 0xff));
assert.equal(nonCanonical.status, 1);
assert.equal(nonCanonical.stdout.length, 0);

assert.throws(() => wasm.ml_kem_decapsulate(new Uint8Array(), secretKey));
assert.throws(() => wasm.ml_kem_decapsulate(ciphertext.subarray(1), secretKey));
assert.throws(() => wasm.ml_kem_decapsulate(ciphertext, secretKey.subarray(1)));

const modified = Buffer.from(ciphertext);
modified[0] ^= 0xff;
const rejectedSecret = Buffer.from(wasm.ml_kem_decapsulate(modified, secretKey));
assert.equal(rejectedSecret.length, 32);
assert.notDeepEqual(rejectedSecret, nativeSecret);

const otherKeypair = wasm.generate_ml_kem_keypair();
const wrongSecret = Buffer.from(
    wasm.ml_kem_decapsulate(ciphertext, Uint8Array.from(otherKeypair.secret_key)),
);
assert.notDeepEqual(wrongSecret, nativeSecret);

console.log("Native AWS-LC encapsulation / actual WASM RustCrypto decapsulation: passed.");
console.log("Missing, malformed, tampered, and wrong-key cases: passed.");
