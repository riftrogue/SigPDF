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
  adobeRevocation?: "unchecked",
): Promise<RevocationResult> {
  const dssStatus = dss.status;
  const evidence = [...(cms ?? []), ...dss.entries];
  const revocationChecks: RevocationCheck[] = [];
  const unknown = (revocationReason: RevocationResult["revocationReason"]): RevocationResult =>
    ({ dssStatus, revocation: "unknown", revocationReason, revocationChecks });
  if (!evidence.length) return unknown(adobeRevocation || dssStatus === "partial" ? "incomplete" : "missing");
  if (trust !== "trusted" || chain.certificates.length < 2) return unknown("path-unresolved");
  if (evidence.length > 16 || (cms?.length ?? 0) > 8) return unknown("limit-exceeded");
  let complete = !adobeRevocation && dssStatus !== "partial";
  try {
    const path = chain.certificates.map(entry => decode(entry.certificate));
    for (const [certificateIndex, subject] of path.slice(0, -1).entries()) {
      const issuer = path[certificateIndex + 1]!;
      let good = false;
      for (const [index, item] of evidence.entries()) {
        const origin = index < (cms?.length ?? 0) ? "cms" : "dss";
        const source = item instanceof CertificateRevocationList ? "crl" :
          item.otherRevInfoFormat === "1.3.6.1.5.5.7.16.2" ? "ocsp" : "other";
        let status: RevocationCheck["status"] = "unsupported";
        try {
          if (item instanceof CertificateRevocationList) status = await checkCrl(item, subject, issuer, now);
          else if (source === "ocsp") status = await checkOcsp(item, subject, path.slice(certificateIndex + 1), now);
        } catch {
          status = "unverified";
        }
        revocationChecks.push({ certificateIndex, origin, source, status });
        if (status === "good") good = true;
      }
      if (!good) complete = false;
    }
  } catch {
    return unknown("incomplete");
  }
  const revoked = revocationChecks.some(check => check.status === "revoked");
  if (!revoked && !complete) return unknown("incomplete");
  return { dssStatus, revocation: revoked ? "revoked" : "good", revocationReason: "checked", revocationChecks };
}
