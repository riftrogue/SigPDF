import { signatureBinding } from "./pdf/binding.ts";
import { prepareIssuerCrls } from "./revocation/archive.ts";
import { readDss } from "./pdf/dss.ts";
import { decideSignature, summarizeDocument } from "./verification/decision.ts";
import { checkRevocation } from "./revocation/check.ts";
import { checkPermissions } from "./pdf/permissions.ts";
import { analyzeRevision } from "./pdf/revisions.ts";
import { validatePath } from "./trust/validate.ts";
import { loadTrustStore } from "./trust/store.ts";
import { verifyIntegrity } from "./cms/integrity.ts";
import { openPdf } from "./pdf/openPdf.ts";
import { discoverSignatures } from "./pdf/signatures.ts";
import type { SignatureResult, VerificationResult, VerifyOptions } from "./types.ts";

export type {
  VerificationPolicy, VerificationWarning, DocumentDecision, SignatureDecision, SignatureFailure, UnresolvedCheck,
  CertificateChain, CertificateDetails, NameAttribute, PathValidation, SignerCertificate, TrustIssue,
  RevocationCheck, RevocationResult, RevisionAnalysis, RevisionChange, TimestampResult, SignatureAlgorithm, SignatureResult, TrustStore, TrustStoreStatus, VerificationResult, VerifyOptions,
} from "./types.ts";
export { recognizedIssuer } from "./trust/issuers.ts";
export const maxPdfBytes = 10 * 1024 * 1024;

/** Inspect a snapshot of the original PDF. */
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
    const policy = options.policy === undefined ? "current-time" : options.policy;
    const issuerCrls = prepareIssuerCrls(options.issuerCrls ?? []);
    if (issuerCrls === "limit-exceeded") return { status: "limit-exceeded" };
    const bytes = new Uint8Array(input);
    const store = loadTrustStore(options.trustStore);
    const timestampStore = loadTrustStore(options.timestampTrustStore ?? null);
    const policies = new Set(options.timestampPolicyOids ?? []);
    const opened = await openPdf(bytes, options.password);
    if (opened.status !== "opened") return opened;
    failure = "discovery-failed";
    try {
      const found = await discoverSignatures(opened.document, bytes);
      if (found.status !== "candidates") return found;
      const local = await store;
      const dss = readDss(bytes);
      const timestampContext = { store: await timestampStore, policies, now, dss };
      const signatures: SignatureResult[] = [];
      // Verify sequentially to avoid allocating a full signed buffer per signer at once.
      for (const item of found.signatures) {
        const { evidence, archiveCrls, ...check } = await verifyIntegrity(bytes, item, local.anchors, timestampContext);
        const path = validatePath(check.chain, local, now);
        const status = await checkRevocation(evidence, dss, check.chain, path.trust, now,
          check.adobeRevocation, archiveCrls, issuerCrls);
        if (status.revocationChecks.some(entry => entry.origin === "adobe")) check.adobeRevocation = "evaluated";
        const revision = analyzeRevision(bytes, item);
        if (check.integrity === "passed") checkPermissions(bytes, item, revision);
        const observations = {
          ...check, ...path, ...status, ...revision,
          trustStore: { ...local.info },
          extraction: item.status,
        };
        let atTimestamp: SignatureResult["atTimestamp"];
        // RFC 3161 establishes existence by genTime. Preserve the current-time verdict.
        if (check.integrity === "passed" && check.timestamp === "trusted" && check.timestampEvidence) {
          const instant = new Date(check.timestampEvidence.claimedTime);
          const historical = validatePath(check.chain, local, instant);
          const revocation = await checkRevocation(evidence, dss, check.chain, historical.trust,
            instant, check.adobeRevocation, archiveCrls, issuerCrls);
          atTimestamp = { ...historical, ...revocation };
        }
        const facts = { ...observations, ...(atTimestamp && { atTimestamp }),
          pdfBindingReason: signatureBinding(bytes, item, found.signatures.length) };
        const result: SignatureResult = { ...facts, ...decideSignature(facts, policy) };
        if (item.status === "unsupported" && item.issue) result.extractionIssue = item.issue;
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
      return { status: "inspected", document: summarizeDocument(signatures), signatures };
    } finally {
      await opened.close();
    }
  } catch {
    return { status: failure };
  }
}
