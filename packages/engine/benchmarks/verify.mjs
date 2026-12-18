// Node 24, synthetic data only. No files or passwords are accepted as arguments.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { verifyPdf } from "../src/index.ts";
import { ecKeys, issue, signedSample } from "../tests/fixtures/chain.ts";

const read = name => readFileSync(new URL("../tests/fixtures/" + name, import.meta.url), "ascii");
const original = Buffer.from(read("signed.txt"), "base64");
const tampered = Buffer.from(original);
tampered.write("300", tampered.indexOf("200 200 ]"));
const trusted = JSON.parse(read("trusted.json"));
const trustStore = {
  version: "sample-only",
  anchors: [{ id: "synthetic", certificate: Buffer.from(trusted.root, "base64"), fingerprintSha256: trusted.fingerprint }],
};

// Enlarge the signed first span with PDF whitespace. Rebuild offsets before signing.
async function largeSample() {
  const key = await ecKeys();
  const cert = await issue(1, "Benchmark", key, "Benchmark", key, false);
  const pad = 4 * 1024 * 1024;
  let data = original.toString("latin1").replace("1 0 obj", " ".repeat(pad) + "1 0 obj");
  data = data.replace(/(\d{10}) 00000 n/g, (_, n) => String(Number(n) + pad).padStart(10, "0") + " 00000 n");
  data = data.replace(/startxref\n(\d+)/, (_, n) => "startxref\n" + (Number(n) + pad));
  const start = data.indexOf("<", data.indexOf("/Contents"));
  const end = data.indexOf(">", start) + 1;
  const range = [start, end, data.length - end].map(n => String(n).padStart(10)).join(" ");
  data = data.replace(/\[ 0 +\d+ +\d+ +\d+ \]/, "[ 0 " + range + " ]");
  assert.equal(data.indexOf("<", data.indexOf("/Contents")), start);
  return signedSample(cert, key, [cert], true, Buffer.from(data, "latin1"));
}

const mib = bytes => +(bytes / 1048576).toFixed(2);
async function measure(name, bytes, integrity, options = {}) {
  const times = [];
  const heap = [];
  const buffers = [];
  for (let i = 0; i <= 7; i++) {
    global.gc();
    const before = process.memoryUsage();
    const start = performance.now();
    const result = await verifyPdf(bytes, { password: "synthetic", ...options });
    const elapsed = performance.now() - start;
    const after = process.memoryUsage();
    assert.equal(result.status, "inspected");
    assert.equal(result.signatures.length, 1);
    assert.equal(result.signatures[0].integrity, integrity);
    if (options.trustStore) assert.equal(result.signatures[0].trust, "trusted");
    if (i === 0) continue;
    times.push(elapsed);
    heap.push(after.heapUsed - before.heapUsed);
    buffers.push(after.arrayBuffers - before.arrayBuffers);
  }
  const median = values => values.sort((a, b) => a - b)[3];
  console.log({ name, bytes: bytes.length, medianMs: +median(times).toFixed(1),
    heapDeltaMiB: mib(median(heap)), bufferDeltaMiB: mib(median(buffers)) });
}

console.log(process.version, process.platform, process.arch, "7 measured runs after one warm-up per case");
await measure("RSA", original, "passed");
await measure("Changed RSA", tampered, "failed");
await measure("Trusted ECDSA", Buffer.from(trusted.pdf, "base64"), "passed", { trustStore });
await measure("Padded ECDSA", await largeSample(), "passed");
