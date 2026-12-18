import type { VerificationResult } from "@sigpdf/engine";

export type Request = { selected: File | undefined; sample: string; password: string; crls?: File[] };
export type Reply =
  | { kind: "local"; report: string }
  | { kind: "inspected"; result: VerificationResult; sampleTrust: boolean }
  | { kind: "oversized" | "crl-limit" | "failed" };
type Outcome = Reply | { kind: "cancelled" | "timeout" };

// One worker owns one inspection. Termination also interrupts synchronous parsing.
export function startInspection(request: Request) {
  const worker = new Worker(new URL("./verify.worker.ts", import.meta.url), { type: "module" });
  let resolve!: (value: Outcome) => void;
  const promise = new Promise<Outcome>(complete => { resolve = complete; });
  let finished = false;
  const timer = setTimeout(() => finish({ kind: "timeout" }), 30_000);
  function finish(outcome: Outcome) {
    if (finished) return;
    finished = true;
    clearTimeout(timer);
    worker.onmessage = worker.onerror = worker.onmessageerror = null;
    worker.terminate();
    resolve(outcome);
  }
  worker.onmessage = ({ data }) => {
    // The bundled PDF.js handler also emits its own initialization message.
    if (data?.channel === "sigpdf") finish(data.reply);
  };
  worker.onerror = worker.onmessageerror = () => finish({ kind: "failed" });
  try {
    worker.postMessage(request);
  } catch {
    finish({ kind: "failed" });
  }
  return { promise, cancel: () => finish({ kind: "cancelled" }) };
}
