const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const path = require("node:path");

const wasm = require(path.resolve(process.argv[2]));
const peer = path.resolve(process.argv[3]);

function encapsulate(key) {
    return spawnSync(peer, ["1024"], {
        input: key,
        maxBuffer: 4096,
        timeout: 5000,
    });
}

function keyPair() {
    const client = wasm.MlKem1024Client.generate();
    const publicKey = client.public_key();
    assert.equal(publicKey.length, 1568);
    return { client, publicKey };
}

const { client, publicKey } = keyPair();
const positive = encapsulate(publicKey);
assert.equal(positive.status, 0, String(positive.stderr));
assert.equal(positive.stdout.length, 1568 + 32);
const ciphertext = positive.stdout.subarray(0, 1568);
const expectedSecret = positive.stdout.subarray(1568);
assert.deepEqual(Buffer.from(client.decapsulate(ciphertext)), expectedSecret);
assert.throws(() => client.decapsulate(ciphertext));

for (const key of [Buffer.alloc(0), Buffer.alloc(1184), Buffer.alloc(1569),
                  Buffer.alloc(1568, 0xff)]) {
    const result = encapsulate(key);
    assert.equal(result.status, 1);
    assert.equal(result.stdout.length, 0);
}

for (const size of [0, 1088, 1567, 1569]) {
    const invalid = keyPair().client;
    assert.throws(() => invalid.decapsulate(new Uint8Array(size)));
    assert.throws(() => invalid.decapsulate(ciphertext));
}

const tamper = keyPair();
const offered = encapsulate(tamper.publicKey);
assert.equal(offered.status, 0, String(offered.stderr));
assert.equal(offered.stdout.length, 1600);
const modified = Buffer.from(offered.stdout.subarray(0, 1568));
modified[0] ^= 0xff;
const rejectedSecret = Buffer.from(tamper.client.decapsulate(modified));
assert.equal(rejectedSecret.length, 32);
assert.notDeepEqual(rejectedSecret, offered.stdout.subarray(1568));

const wrong = keyPair();
const wrongSecret = Buffer.from(wrong.client.decapsulate(ciphertext));
assert.notDeepEqual(wrongSecret, expectedSecret);

console.log("ML-KEM-1024 native/WASM cross-backend and single-use key boundary passed.");
