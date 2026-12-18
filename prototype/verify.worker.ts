import { issuerLists } from "./crls";
import { diagnostics } from "./diagnostics";
import { maxPdfBytes, verifyPdf } from "@sigpdf/engine/worker";
import { inspectionInput } from "./input";
import type { Request, Reply } from "./run";

async function inspect({ selected, sample, password, crls = [] }: Request): Promise<Reply> {
  if (selected && selected.size > maxPdfBytes) return { kind: "oversized" };
  const issuerCrls = selected ? await issuerLists(crls) : [];
  if (!issuerCrls) return { kind: "crl-limit" };
  const { bytes, ...options } = await inspectionInput(selected, sample);
  const result = await verifyPdf(bytes, { ...options, password, issuerCrls });
  if (selected) return { kind: "local", report: diagnostics(result, issuerCrls.length) };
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
