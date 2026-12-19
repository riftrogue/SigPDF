import { recognizedIssuer } from "@sigpdf/engine";
import type { VerificationResult } from "@sigpdf/engine";

// Only emit fixed labels. Never serialize a result, PDF string or exception.
function label(value: unknown, allowed: string) {
  return allowed.split(" ").find(item => item === value) ?? "unknown";
}

export function diagnostics(result: VerificationResult, listCount = 0): string {
  const lines = ["SigPDF · Local diagnostics"];
  if (result.status !== "inspected") {
    lines.push("Status: " + label(result.status,
      "password-required incorrect-password open-failed discovery-failed limit-exceeded none-detected"));
    if (result.status === "none-detected") lines.push("Discovery inconclusive.");
    return lines.join("\n");
  }
  lines.push("Local CRLs supplied: " + listCount);
  for (const [i, s] of result.signatures.entries()) {
    const issues = new Set(s.trustIssues.map(issue => label(issue.code,
      "store-disabled store-unavailable anchor-missing untrusted-root incomplete-path invalid-certificate " +
      "not-yet-valid expired signer-is-ca issuer-not-ca key-usage extended-key-usage path-length duplicate-extension unsupported-extension")));
    lines.push(
      "",
      "Signature " + (i + 1),
      "Extraction: " + label(s.extractionIssue ?? s.extraction, "extracted unsupported shared-contents"),
      "Format: " + label(s.details?.subFilter, "adbe.pkcs7.detached ETSI.CAdES.detached adbe.pkcs7.sha1 ETSI.RFC3161 adbe.x509.rsa_sha1"),
      "Algorithm: " + label(s.algorithm?.scheme, "RSASSA-PKCS1-v1_5 RSA-PSS ECDSA") +
        " · " + label(s.algorithm?.hash, "SHA-256 SHA-384 SHA-512"),
      "Integrity: " + label(s.integrity, "passed failed unsupported indeterminate"),
      "Chain: " + label(s.chain.status, "anchor-found not-built self-signed-end issuer-missing signature-mismatch ambiguous cycle unsupported indeterminate limit-exceeded"),
      "Trust: " + label(s.trust, "trusted untrusted indeterminate"),
      "Revocation: " + label(s.revocation, "good revoked unknown") +
        " · " + label(s.revocationReason, "missing path-unresolved limit-exceeded incomplete checked"),
      "Timestamp: " + label(s.timestamp, "trusted unchecked absent unsupported failed indeterminate"),
      "Coverage: " + label(s.coverage, "current-file earlier-revision partial indeterminate"),
      "Changes: " + label(s.modifications, "no-later-bytes incremental-update trailing-data indeterminate"),
      "Permission: " + label(s.modificationPermission, "not-applicable indeterminate permitted prohibited"),
      "Validity: " + label(s.validity, "invalid indeterminate"),
    );
    if (s.integrity === "passed" && s.trust === "trusted" && s.chain.status === "anchor-found") {
      for (const [i, cert] of s.chain.certificates.entries()) {
        const role = i ? "CA " + i : "Signer";
        if (i) lines.push(role + " profile: " + (recognizedIssuer(cert.fingerprintSha256) ?? "unrecognized"));
        if (i === s.chain.certificates.length - 1) break;
        const hints = cert.discovery;
        lines.push(role + " extensions: CRL URI " + (hints.crlUri ? "yes" : "no") +
          ", OCSP URI " + (hints.ocspUri ? "yes" : "no") + ", policies " + (hints.policyOids.length ? "present" : "absent"));
      }
    }
    const local = s.revocationChecks.filter(check => check.origin === "local");
    for (let index = 0; index < s.chain.certificates.length - 1; index++) {
      const statuses = local.filter(check => check.certificateIndex === index)
        .map(check => label(check.status, "good revoked unknown stale unsupported unverified unrelated"));
      if (statuses.length) lines.push("Local CRLs for " + (index ? "CA " + index : "signer") + ": " + statuses.join(", "));
    }
    if (issues.size) lines.push("Trust issues: " + [...issues].join(", "));
    if (s.cmsLimit) lines.push("CMS limit: " + label(s.cmsLimit, "node-count nesting-depth certificate-count"));
    if (s.certificateBinding) lines.push("Binding: " + label(s.certificateBinding, "matched mismatch missing unsupported indeterminate"));
  }
  return lines.join("\n");
}
