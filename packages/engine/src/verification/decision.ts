import type { DocumentDecision, SignatureDecision, SignatureResult, VerificationPolicy } from "../types.ts";

type Observations = Pick<SignatureResult,
  "extraction" | "integrity" | "certificateBinding" | "trust" | "coverage" | "modificationPermission" | "revocation" | "timestamp" | "pdfBindingReason" | "evaluatedAt" | "trustIssues" | "atTimestamp"
>;

/** Keep independent findings even after a conclusive failure. */
export function decideSignature(check: Observations, verificationPolicy: VerificationPolicy = "current-time"): SignatureDecision {
  const failures: SignatureDecision["failures"] = [];
  const unresolved: SignatureDecision["unresolved"] = [];

  if (check.extraction === "unsupported") unresolved.push("extraction-unsupported");
  if (check.certificateBinding === "mismatch") failures.push("certificate-binding-mismatch");
  else if (check.integrity === "failed") failures.push("integrity-failed");
  else if (check.extraction === "extracted" && check.integrity !== "passed") unresolved.push(`integrity-${check.integrity}`);

  const current = verificationPolicy === "current-time";
  const historical = verificationPolicy === "historical";
  const path = current ? check : historical && check.timestamp === "trusted" && check.integrity === "passed"
    ? check.atTimestamp : undefined;
  if (!current && !historical) unresolved.push("policy-unsupported");
  if (historical && !path) unresolved.push("historical-time-unestablished");
  if (path?.trust === "untrusted") failures.push("certificate-untrusted");
  if (path?.trust === "indeterminate") unresolved.push("trust-indeterminate");
  if (path?.revocation === "revoked") failures.push("certificate-revoked");
  if (path?.revocation === "unknown") unresolved.push("revocation-unknown");
  const certificateValidity = path?.trustIssues.some(issue => issue.code === "expired" || issue.code === "not-yet-valid")
    ? "failed" : !path || path.trustIssues.some(issue =>
      issue.code === "incomplete-path" || issue.code === "invalid-certificate" ||
      issue.code === "store-disabled" || issue.code === "store-unavailable") ? "unknown" : "passed";

  if (check.coverage === "partial" || check.coverage === "indeterminate") {
    unresolved.push(`coverage-${check.coverage}`);
  }
  if (check.modificationPermission === "prohibited") failures.push("modification-prohibited");
  if (check.modificationPermission === "indeterminate") {
    unresolved.push("permission-indeterminate");
  }

  if (check.pdfBindingReason !== "verified" || check.coverage !== "current-file") unresolved.push("pdf-binding-unconfirmed");
  const warnings: SignatureDecision["warnings"] = [
    check.timestamp === "trusted" ? "exact-signing-time-unknown" : `timestamp-${check.timestamp}`,
  ];
  const unsupported = (!current && !historical) || (check.extraction === "extracted" && check.integrity === "unsupported");
  return {
    verificationPolicy, policyVersion: "0.0.9", policyTime: path?.evaluatedAt ?? null,
    pdfBinding: check.pdfBindingReason === "verified" ? "confirmed" : "unconfirmed",
    pdfBindingReason: check.pdfBindingReason, certificateValidity, warnings, failures, unresolved,
    validity: failures.length ? "invalid" : unsupported ? "unsupported" : unresolved.length ? "indeterminate" : "valid",
  };
}

export function summarizeDocument(signatures: readonly SignatureDecision[]): DocumentDecision {
  const invalidSignatureIndices: number[] = [];
  const unresolvedSignatureIndices: number[] = [];
  for (const [index, signature] of signatures.entries()) {
    if (signature.validity === "invalid") invalidSignatureIndices.push(index);
    if (signature.unresolved.length) unresolvedSignatureIndices.push(index);
  }
  return {
    validity: invalidSignatureIndices.length ? "invalid" :
      signatures.some(s => s.validity === "unsupported") ? "unsupported" :
      signatures.length && signatures.every(s => s.validity === "valid") ? "valid" : "indeterminate",
    invalidSignatureIndices, unresolvedSignatureIndices,
  };
}
