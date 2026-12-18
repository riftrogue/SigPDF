// Exercise the built browser bundle under Node. This cannot test browser CSP or rendering.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";

if (!isMainThread) {
  const events = new EventTarget();
  Object.assign(globalThis, {
    self: globalThis, process: undefined, onmessage: null,
    addEventListener: events.addEventListener.bind(events),
    removeEventListener: events.removeEventListener.bind(events),
    postMessage: (data, transfer) => parentPort.postMessage(data, transfer),
    fetch: () => { throw new Error("Unexpected fetch"); },
  });
  await import(workerData);
  parentPort.once("message", data => {
    const event = new MessageEvent("message", { data });
    events.dispatchEvent(event);
    globalThis.onmessage(event);
  });
} else {
  const assets = new URL("./dist/assets/", import.meta.url);
  const bundle = readdirSync(assets).find(name => /^verify\.worker-.*\.js$/.test(name));
  assert.ok(bundle, "Build the prototype first");
  async function run(sample, password = "synthetic", selected) {
    const worker = new Worker(new URL(import.meta.url), { workerData: new URL(bundle, assets).href });
    const timer = setTimeout(() => worker.terminate(), 30000);
    try {
      return await new Promise((resolve, reject) => {
        worker.on("error", reject);
        worker.on("exit", () => reject(new Error("Worker exited without a reply")));
        worker.on("message", data => {
          if (data.channel === "sigpdf") resolve(data.reply);
        });
        worker.postMessage({ sample, password, selected });
      });
    } finally {
      clearTimeout(timer);
      await worker.terminate();
    }
  }
  assert.equal((await run("original", "")).result.status, "password-required");
  assert.equal((await run("original", "wrong")).result.status, "incorrect-password");
  for (const sample of ["original", "tampered", "trusted"]) {
    const reply = await run(sample);
    assert.equal(reply.result.status, "inspected");
    const [signature] = reply.result.signatures;
    assert.equal(signature.integrity, sample === "tampered" ? "failed" : "passed");
    assert.equal(signature.trust, sample === "trusted" ? "trusted" : "untrusted");
  }
  const { pdf } = JSON.parse(readFileSync(new URL("../packages/engine/tests/fixtures/trusted.json", import.meta.url)));
  const local = await run("trusted", "synthetic", new File([Buffer.from(pdf, "base64")], "local.pdf"));
  assert.equal(local.sampleTrust, false);
  assert.equal(local.result.signatures[0].trust, "indeterminate");
  assert.equal((await run("original", "", new Blob([new Uint8Array(10485761)]))).kind, "oversized");
  console.log("Built worker passed all seven synthetic cases");
}
