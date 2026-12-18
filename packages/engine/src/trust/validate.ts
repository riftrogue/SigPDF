import { BitString, fromDER } from "asn1js";
import { BasicConstraints, Certificate, ExtKeyUsage } from "pkijs";
import type { CertificateChain, PathValidation, TrustIssue } from "../types.ts";
import { bundled } from "./bundled.ts";
import type { LoadedStore } from "./store.ts";

const basicConstraints = "2.5.29.19";
const keyUsage = "2.5.29.15";
const extendedKeyUsage = "2.5.29.37";
const ocspSigning = "1.3.6.1.5.5.7.3.9";
const timeStamping = "1.3.6.1.5.5.7.3.8";
const documentSigning = "1.3.6.1.5.5.7.3.36";
// CCA interoperability guidelines, document-signing EKUs in subscriber profiles.
const ccaDocumentSigning = new Set(["1.3.6.1.4.1.311.10.3.12", "1.2.840.113583.1.1.5"]);
const unsupportedConstraints = new Set(["2.5.29.30", "2.5.29.33", "2.5.29.36", "2.5.29.54"]);

function checkExtensions(cert: Certificate, index: number, subordinateCAs: number, issues: TrustIssue[], purpose: string, ccaLeaf = false) {
  const seen = new Set<string>();
  let ca = false;
  for (const ext of cert.extensions ?? []) {
    const oid = ext.extnID;
    const report = (code: TrustIssue["code"]) => issues.push({ code, certificateIndex: index, extensionOid: oid });
    if (seen.has(oid)) {
      report("duplicate-extension");
      continue;
    }
    seen.add(oid);
    if (oid !== basicConstraints && oid !== keyUsage && oid !== extendedKeyUsage) {
      if (ext.critical || unsupportedConstraints.has(oid)) report("unsupported-extension");
      continue;
    }

    const bytes = ext.extnValue.valueBlock.valueHexView;
    const decoded = fromDER(bytes, { maxDepth: 8, maxNodes: 128 });
    if (decoded.offset !== bytes.length) {
      report("invalid-certificate");
      continue;
    }
    const schema = decoded.result;
    if (oid === basicConstraints) {
      const basic = new BasicConstraints({ schema });
      ca = basic.cA;
      const limit = basic.pathLenConstraint;
      if (limit !== undefined) {
        if (!ca || typeof limit !== "number" || !Number.isSafeInteger(limit) || limit < 0) {
          report("invalid-certificate");
        } else if (subordinateCAs > limit) report("path-length");
      }
    } else if (oid === keyUsage) {
      if (!(schema instanceof BitString) || schema.idBlock.isConstructed) {
        report("invalid-certificate");
        continue;
      }
      const flags = schema.valueBlock.valueHexView[0] ?? 0;
      // RFC 5280 bits 0/1 authorize signing, bit 5 authorizes certificate issuance.
      const issuesCertificates = (flags & 0x04) !== 0;
      if (index === 0 ? !(flags & 0xc0) || issuesCertificates : !issuesCertificates) report("key-usage");
    } else {
      const purposes = new ExtKeyUsage({ schema }).keyPurposes;
      const allowed = index === 0 && purpose === timeStamping
        ? ext.critical && purposes.length === 1 && purposes[0] === timeStamping
        : index === 0 && purpose === ocspSigning ? purposes.includes(ocspSigning)
        : purposes.includes(purpose) || purposes.includes("2.5.29.37.0");
      const legacySigning = ccaLeaf && !ext.critical && purposes.some(oid => ccaDocumentSigning.has(oid));
      if (!allowed && !legacySigning) {
        report("extended-key-usage");
      }
    }
  }
  if (index === 0 && (purpose === timeStamping || purpose === ocspSigning) && !seen.has(extendedKeyUsage)) {
    issues.push({ code: "extended-key-usage", certificateIndex: index });
  }
  if (index === 0 && ca) issues.push({ code: "signer-is-ca", certificateIndex: index });
  if (index > 0 && !ca) issues.push({ code: "issuer-not-ca", certificateIndex: index });
}

/** Recheck EKU constraints for the responder role on an already trusted issuer path. */
export function permitsOcsp(responder: Certificate, issuers: readonly Certificate[]): boolean {
  const issues: TrustIssue[] = [];
  checkExtensions(responder, 0, 0, issues, ocspSigning);
  for (const [i, issuer] of issuers.entries()) checkExtensions(issuer, i + 1, 0, issues, ocspSigning);
  return !issues.length;
}

/** Apply policy at the supplied instant to the exact path whose links buildChain verified. */
export function validatePath(chain: CertificateChain, store: LoadedStore, now: Date, role: "document" | "timestamp" = "document"): PathValidation {
  const issues: TrustIssue[] = [];
  const last = chain.certificates.length - 1;
  let ccaDocumentPath = false;
  if (store.info.status !== "loaded") {
    issues.push({ code: store.info.status === "disabled" ? "store-disabled" : "store-unavailable" });
  } else if (chain.status === "anchor-found") {
    const end = chain.certificates[last]?.certificate;
    const pinned = store.anchors.some(a => a.id === chain.anchor?.id &&
      a.fingerprintSha256 === chain.anchor.fingerprintSha256 &&
      end?.length === a.bytes.length && a.bytes.every((byte, i) => end[i] === byte));
    if (!pinned) issues.push({ code: "anchor-missing" });
    // A caller-controlled ID or a matching issuer name cannot select this profile.
    ccaDocumentPath = pinned && role === "document" && bundled.anchors.some(anchor =>
      anchor.id === "cca-india-2022" && anchor.fingerprintSha256 === chain.anchor?.fingerprintSha256);
  } else if (chain.status === "self-signed-end") {
    issues.push({ code: "untrusted-root", certificateIndex: last });
  } else {
    issues.push({ code: "incomplete-path" });
  }

  let subordinateCAs = 0;
  for (const [index, details] of chain.certificates.entries()) {
    try {
      const bytes = details.certificate;
      const decoded = fromDER(bytes, { maxDepth: 32, maxNodes: 1024 });
      if (decoded.offset !== bytes.length) throw new Error("Invalid DER");
      const cert = new Certificate({ schema: decoded.result });
      const start = cert.notBefore.value.getTime();
      const end = cert.notAfter.value.getTime();
      if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) {
        issues.push({ code: "invalid-certificate", certificateIndex: index });
      } else if (now.getTime() < start) {
        issues.push({ code: "not-yet-valid", certificateIndex: index });
      } else if (now.getTime() > end) {
        issues.push({ code: "expired", certificateIndex: index });
      }
      checkExtensions(cert, index, subordinateCAs, issues, role === "timestamp" ? timeStamping : documentSigning,
        ccaDocumentPath && index === 0);
      // Path length excludes the target and self-issued intermediates.
      if (index > 0 && !cert.issuer.isEqual(cert.subject.valueBeforeDecode)) subordinateCAs++;
    } catch {
      issues.push({ code: "invalid-certificate", certificateIndex: index });
    }
  }

  const unresolved = new Set<TrustIssue["code"]>([
    "store-disabled", "store-unavailable", "anchor-missing", "incomplete-path", "unsupported-extension",
  ]);
  const failed = issues.some(issue => !unresolved.has(issue.code));
  return {
    evaluatedAt: now.toISOString(),
    trust: failed ? "untrusted" : issues.length ? "indeterminate" : "trusted",
    trustIssues: issues,
  };
}
