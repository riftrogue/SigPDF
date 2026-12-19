import { consistent, type Observation } from "./freshness.ts";
import { issuerProfile } from "../trust/issuers.ts";
import { readCrl, type CrlReader } from "./archive.ts";
import type { Dss } from "../pdf/dss.ts";
import { fromDER } from "asn1js";
import { Certificate, CertificateRevocationList, type SignedData } from "pkijs";
import type { CertificateChain, PathValidation, RevocationCheck, RevocationResult } from "../types.ts";
import { checkCrl, checkOcsp } from "./issuer.ts";

function decode(bytes: Uint8Array) {
  const decoded = fromDER(bytes, { maxDepth: 32, maxNodes: 1024 });
  if (decoded.offset !== bytes.length) throw new Error("Invalid path certificate");
  return new Certificate({ schema: decoded.result });
}

/** Only a complete, independently trusted path identifies authoritative issuers. */
export async function checkRevocation(
  cms: SignedData["crls"], dss: Dss, chain: CertificateChain, trust: PathValidation["trust"], now: Date,
  adobeRevocation?: "unchecked" | "evaluated", archiveCrls?: Uint8Array[], local: readonly CrlReader[] = [],
): Promise<RevocationResult> {
  const dssStatus = dss.status;
  const evidence = [...(cms ?? []), ...dss.entries];
  const revocationChecks: RevocationCheck[] = [];
  const certificateRevocation: RevocationResult["certificateRevocation"] = chain.certificates
    .slice(0, chain.status === "anchor-found" ? -1 : undefined).map(() => "unknown");
  const unknown = (revocationReason: RevocationResult["revocationReason"]): RevocationResult =>
    ({ dssStatus, revocation: "unknown", revocationReason, certificateRevocation, revocationChecks });
  if (!evidence.length && !archiveCrls?.length && !local.length) return unknown(adobeRevocation || dssStatus === "partial" ? "incomplete" : "missing");
  if (trust !== "trusted" || chain.certificates.length < 2) return unknown("path-unresolved");
  if ((archiveCrls?.length ?? 0) > 8 || evidence.length > 16 || (cms?.length ?? 0) > 8) return unknown("limit-exceeded");
  const archived = (archiveCrls ?? []).map(readCrl);
  const lists = [...archived, ...local];
  let conflict = false;
  let complete = (!adobeRevocation || archived.length > 0) && dssStatus !== "partial";
  try {
    const path = chain.certificates.map(entry => decode(entry.certificate));
    for (const [certificateIndex, subject] of path.slice(0, -1).entries()) {
      const issuer = path[certificateIndex + 1]!;
      const rule = issuerProfile(chain.certificates[certificateIndex + 1]!.fingerprintSha256);
      let usable = true;
      for (const [index, item] of evidence.entries()) {
        const origin = index < (cms?.length ?? 0) ? "cms" : "dss";
        const source = item instanceof CertificateRevocationList ? "crl" :
          item.otherRevInfoFormat === "1.3.6.1.5.5.7.16.2" ? "ocsp" : "other";
        const info: Observation = {};
        let status: RevocationCheck["status"] = "unsupported";
        try {
          if (item instanceof CertificateRevocationList) status = await checkCrl(item, subject, issuer, now, undefined, rule, info);
          else if (source === "ocsp") status = await checkOcsp(item, subject, path.slice(certificateIndex + 1), now);
        } catch {
          status = "unverified";
        }
        revocationChecks.push({ ...info, certificateIndex, origin, source, status });
        if (status === "unsupported" || status === "unverified") usable = false;
      }
      for (const [index, verify] of lists.entries()) {
        const origin = index < archived.length ? "adobe" : "local";
        const info: Observation = {};
        let status: RevocationCheck["status"] = "unsupported";
        try {
          if (verify) status = await verify(subject, issuer, now, rule, info);
        } catch {
          status = "unverified";
        }
        revocationChecks.push({ ...info, certificateIndex, origin, source: "crl", status });
        if (status === "unsupported" || status === "unverified") usable = false;
      }
      const checks = revocationChecks.filter(c => c.certificateIndex === certificateIndex);
      const ordered = consistent(checks);
      if (!ordered) conflict = true;
      if (checks.some(c => c.status === "revoked")) certificateRevocation[certificateIndex] = "revoked";
      else if (usable && ordered && checks.some(c => c.status === "good")) certificateRevocation[certificateIndex] = "good";
      else complete = false;
    }
  } catch {
    return unknown("incomplete");
  }
  const revoked = revocationChecks.some(check => check.status === "revoked");
  if (!revoked && conflict) return unknown("crl-conflict");
  if (!revoked && !complete) return unknown("incomplete");
  return { dssStatus, revocation: revoked ? "revoked" : "good", revocationReason: "checked", certificateRevocation, revocationChecks };
}
