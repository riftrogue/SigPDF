import type { DocumentDecision, SignatureDecision, SignatureResult } from "../types.ts";

type Observations = Pick<SignatureResult,
  "extraction" | "integrity" | "trust" | "coverage" | "modificationPermission" | "revocation" | "timestamp"
>;

/** Keep independent findings even after a conclusive failure. */
export function decideSignature(check: Observations): SignatureDecision {
  const failures: SignatureDecision["failures"] = [];
  const unresolved: SignatureDecision["unresolved"] = [];

  if (check.extraction === "unsupported") unresolved.push("extraction-unsupported");
  if (check.integrity === "failed") failures.push("integrity-failed");
  else if (check.extraction === "extracted" && check.integrity !== "passed") unresolved.push(`integrity-${check.integrity}`);

  if (check.trust === "untrusted") failures.push("certificate-untrusted");
  if (check.trust === "indeterminate") unresolved.push("trust-indeterminate");
  if (check.revocation === "revoked") failures.push("certificate-revoked");
  if (check.revocation === "unknown") unresolved.push("revocation-unknown");

  if (check.coverage === "partial" || check.coverage === "indeterminate") {
    unresolved.push(`coverage-${check.coverage}`);
  }
  if (check.modificationPermission === "prohibited") failures.push("modification-prohibited");
  if (check.modificationPermission === "indeterminate") {
    unresolved.push("permission-indeterminate");
  }

  // An unsigned timestamp attribute cannot invalidate the outer signature.
  // No supported timestamp outcome establishes trusted signing time yet.
  unresolved.push(`timestamp-${check.timestamp}`);
  return { validity: failures.length ? "invalid" : "indeterminate", failures, unresolved };
}

export function summarizeDocument(signatures: readonly SignatureDecision[]): DocumentDecision {
  const invalidSignatureIndices: number[] = [];
  const unresolvedSignatureIndices: number[] = [];
  for (const [index, signature] of signatures.entries()) {
    if (signature.validity === "invalid") invalidSignatureIndices.push(index);
    if (signature.unresolved.length) unresolvedSignatureIndices.push(index);
  }
  return {
    validity: invalidSignatureIndices.length ? "invalid" : "indeterminate",
    invalidSignatureIndices, unresolvedSignatureIndices,
  };
}
