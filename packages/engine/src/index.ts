import { validatePath } from "./trust/validate.ts";
import { loadTrustStore } from "./trust/store.ts";
import { verifyIntegrity } from "./cms/integrity.ts";
import { openPdf } from "./pdf/openPdf.ts";
import { discoverSignatures } from "./pdf/signatures.ts";
import type { SignatureResult, VerificationResult, VerifyOptions } from "./types.ts";

export type {
  CertificateChain, CertificateDetails, NameAttribute, PathValidation, SignerCertificate, TrustIssue,
  SignatureAlgorithm, SignatureResult, TrustStore, TrustStoreStatus, VerificationResult, VerifyOptions,
} from "./types.ts";
export const maxPdfBytes = 10 * 1024 * 1024;

/** Inspect a snapshot of the original PDF. No result currently establishes full validity. */
export async function verifyPdf(
  input: Uint8Array,
  options: VerifyOptions = {},
): Promise<VerificationResult> {
  if (!(input instanceof Uint8Array)) return { status: "open-failed" };
  if (input.byteLength > maxPdfBytes) return { status: "limit-exceeded" };
  // Preserve a stable source for the entire async operation, including worker transfers.
  let failure: "open-failed" | "discovery-failed" = "open-failed";
  try {
    const now = new Date();
    const bytes = new Uint8Array(input);
    const store = loadTrustStore(options.trustStore);
    const opened = await openPdf(bytes, options.password);
    if (opened.status !== "opened") return opened;
    failure = "discovery-failed";
    try {
      const found = await discoverSignatures(opened.document, bytes);
      if (found.status !== "candidates") return found;
      const local = await store;
      const signatures: SignatureResult[] = [];
      // Verify sequentially to avoid allocating a full signed buffer per signer at once.
      for (const item of found.signatures) {
        const check = await verifyIntegrity(bytes, item, local.anchors);
        const path = validatePath(check.chain, local, now);
        const result: SignatureResult = {
          ...check,
          ...path,
          revocation: "unknown",
          timestamp: "unchecked",
          trustStore: { ...local.info },
          extraction: item.status,
          validity: check.integrity === "failed" || path.trust === "untrusted" ? "invalid" : "indeterminate",
          modifications: "unchecked",
        };
        if (item.status === "extracted") {
          const [, , offset, length] = item.byteRange;
          result.details = {
            byteRange: item.byteRange,
            subFilter: item.subFilter,
            contentsLength: item.contents.length,
            trailingBytes: bytes.length - offset - length,
          };
        }
        signatures.push(result);
      }
      return { status: "inspected", signatures };
    } finally {
      await opened.close();
    }
  } catch {
    return { status: failure };
  }
}
