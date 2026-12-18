// Exercise the built browser bundle under Node. This cannot test browser CSP or rendering.
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { isMainThread, parentPort, Worker, workerData } from "node:worker_threads";
import { mock } from "node:test";
import { startInspection } from "./run.ts";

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
    if (data.selected) {
      const file = data.selected;
      data.selected = {
        size: file.size,
        async arrayBuffer() {
          const bytes = await file.arrayBuffer();
          parentPort.postMessage({ read: bytes.byteLength });
          return bytes;
        },
      };
    }
    const event = new MessageEvent("message", { data });
    events.dispatchEvent(event);
    globalThis.onmessage(event);
  });
} else {
  const assets = new URL("./dist/assets/", import.meta.url);
  const bundle = readdirSync(assets).find(name => /^verify\.worker-.*\.js$/.test(name));
  assert.ok(bundle, "Build the prototype first");
  // Adapt Node threads to the page controller. Signal after reading the file
  // so interruption tests cannot pass by cancelling worker startup.
  let current;
  globalThis.Worker = class extends Worker {
    constructor() {
      super(new URL(import.meta.url), { workerData: new URL(bundle, assets).href });
      current = this;
      this.on("error", error => { throw error; });
      this.on("message", data => {
        if (data.read !== undefined) this.onread?.(data.read);
        else this.onmessage?.({ data });
      });
    }
    terminate() {
      this.stopped = super.terminate();
      return this.stopped;
    }
  };
  async function run(sample, password = "synthetic", selected, interrupt, crls = []) {
    const job = startInspection({ sample, password, selected, crls });
    const worker = current;
    worker.onread = size => {
      assert.ok(size <= 10 * 1024 * 1024);
      if (interrupt === "cancelled") job.cancel();
      if (interrupt === "timeout") mock.timers.tick(30000);
    };
    const reply = await job.promise;
    assert.ok(worker.stopped);
    await worker.stopped;
    return reply;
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
  assert.equal(local.kind, "local");
  assert.deepEqual(Object.keys(local).sort(), ["kind", "report"]);
  assert.doesNotMatch(local.report, /local\.pdf|synthetic|SigPDF test signer|ByteRange|Contents/i);
  assert.match(local.report, /Trust: indeterminate/);
  assert.match(local.report, /Chain: issuer-missing/);
  const snapshot = new URL("../resources/trust-store/local-crls.json", import.meta.url);
  const count = existsSync(snapshot) ? JSON.parse(readFileSync(snapshot)).length : 0;
  assert.ok(local.report.includes("Local CRLs supplied: " + count));
  const selected = new Blob([Buffer.from(pdf, "base64")]);
  const extra = new File([Uint8Array.of(48, 0)], "PRIVATE.crl");
  const manual = await run("original", "synthetic", selected, undefined, [extra]);
  assert.ok(manual.report.includes("Local CRLs supplied: " + (count + 1)));
  assert.doesNotMatch(manual.report, /PRIVATE/);
  for (const files of [Array(9).fill(extra), [new Blob([new Uint8Array(262145)])]]) {
    assert.equal((await run("original", "synthetic", selected, undefined, files)).kind, "crl-limit");
  }
  assert.equal((await run("original", "", new Blob([new Uint8Array(10485761)]))).kind, "oversized");
  // Insert whitespace before the xref and update its offset. The old signed
  // range now covers different bytes, so this must fail integrity.
  const raw = Buffer.from(pdf, "base64").toString("latin1");
  const xref = Number(/startxref\s+(\d+)/.exec(raw)[1]);
  const size = 10 * 1024 * 1024;
  const offset = size - (raw.length - xref) - (String(size).length - String(xref).length);
  const padded = raw.slice(0, xref).padEnd(offset, " ") +
    raw.slice(xref).replace(/startxref\s+\d+/, "startxref\n" + offset);
  const large = new File([Buffer.from(padded, "latin1")], "padded.pdf");
  assert.equal(large.size, size);
  assert.match((await run("original", "synthetic", large)).report, /Integrity: failed/);
  for (const kind of ["cancelled", "timeout"]) {
    // Keep a real watchdog while advancing the page timer deterministically.
    const watchdog = setTimeout(() => { throw new Error("Worker stalled"); }, 30000);
    try {
      mock.timers.enable({ apis: ["setTimeout"] });
      assert.equal((await run("original", "synthetic", large, kind)).kind, kind);
    } finally {
      mock.timers.reset();
      clearTimeout(watchdog);
    }
    assert.equal((await run("original")).result.signatures[0].integrity, "passed");
  }
  console.log("Worker checks passed, including 10 MiB input, cancellation, timeout and retries");
}
