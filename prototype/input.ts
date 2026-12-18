import type { TrustStore } from "@sigpdf/engine";
import { sampleBytes } from "../packages/engine/tests/fixtures/sample";
import trusted from "../packages/engine/tests/fixtures/trusted.json";

function decode(text: string) {
  return Uint8Array.from(atob(text), c => c.charCodeAt(0));
}

/** A local file always gets the normal store, even if the sample selection is stale. */
export async function inspectionInput(selected: File | undefined, sample: string):
  Promise<{ bytes: Uint8Array; trustStore?: TrustStore }> {
  if (selected) return { bytes: new Uint8Array(await selected.arrayBuffer()) };
  if (sample !== "trusted") return { bytes: sampleBytes(sample === "tampered") };
  return {
    bytes: decode(trusted.pdf),
    trustStore: {
      version: "sample-only",
      anchors: [{ id: "synthetic", certificate: decode(trusted.root), fingerprintSha256: trusted.fingerprint }],
    },
  };
}
