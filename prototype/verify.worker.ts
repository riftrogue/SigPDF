import { diagnostics } from "./diagnostics";
import { maxPdfBytes, verifyPdf } from "@sigpdf/engine/worker";
import { inspectionInput } from "./input";
import type { Request, Reply } from "./run";

async function inspect({ selected, sample, password }: Request): Promise<Reply> {
  if (selected && selected.size > maxPdfBytes) return { kind: "oversized" };
  const { bytes, ...options } = await inspectionInput(selected, sample);
  const result = await verifyPdf(bytes, { ...options, password });
  if (selected) return { kind: "local", report: diagnostics(result) };
  return { kind: "inspected", result, sampleTrust: Boolean(options.trustStore) };
}

self.onmessage = async ({ data }: MessageEvent<Request>) => {
  self.onmessage = null;
  try {
    self.postMessage({ channel: "sigpdf", reply: await inspect(data) });
  } catch {
    self.postMessage({ channel: "sigpdf", reply: { kind: "failed" } });
  }
};
