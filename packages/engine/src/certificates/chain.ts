import type { LocalAnchor } from "../trust/store.ts";
import type { Certificate } from "pkijs";
import type { CertificateChain, CertificateDetails } from "../types.ts";
import { inspectCertificate } from "./inspect.ts";

export type EmbeddedCertificate = { cert: Certificate; bytes: Uint8Array };

const maxCandidates = 16;
const maxDepth = 8;
const maxAttempts = 32;
const sha256WithRSA = "1.2.840.113549.1.1.11";
const rsaEncryption = "1.2.840.113549.1.1.1";

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

/** Build the unambiguous prefix only. Check link signatures independently of CA policy. */
export async function buildChain(
  leaf: EmbeddedCertificate,
  signer: CertificateDetails,
  embedded: EmbeddedCertificate[],
  anchors: readonly LocalAnchor[] = [],
): Promise<CertificateChain> {
  const certificates = [signer];
  const stop = (status: CertificateChain["status"]) => ({ status, certificates });
  if (embedded.length > maxCandidates) return stop("limit-exceeded");

  const candidates = [leaf];
  for (const entry of [...embedded, ...anchors]) {
    if (!candidates.some(other => sameBytes(entry.bytes, other.bytes))) candidates.push(entry);
  }

  const seen = new Set([leaf]);
  let child = leaf;
  let attempts = 0;
  try {
    while (true) {
      // Exact DER identity only. Names and embedded self-signatures cannot authorize roots.
      const anchor = anchors.find(entry => sameBytes(entry.bytes, child.bytes));
      if (anchor) {
        return {
          status: "anchor-found", certificates,
          anchor: { id: anchor.id, fingerprintSha256: anchor.fingerprintSha256 },
        };
      }
      const cert = child.cert;
      if (!cert.issuer.typesAndValues.length) return stop("indeterminate");
      // Compare the encoded Names, retaining RDN boundaries and attribute types.
      const matches = candidates.filter(entry =>
        cert.issuer.isEqual(entry.cert.subject.valueBeforeDecode));
      if (!matches.length) return stop("issuer-missing");
      if (cert.signatureAlgorithm.algorithmId !== sha256WithRSA ||
          cert.signature.algorithmId !== sha256WithRSA) return stop("unsupported");

      const verified: EmbeddedCertificate[] = [];
      let unresolved: "unsupported" | "indeterminate" | undefined;
      for (const parent of matches) {
        if (parent.cert.subjectPublicKeyInfo.algorithm.algorithmId !== rsaEncryption) {
          unresolved = "unsupported";
          continue;
        }
        if (++attempts > maxAttempts) return stop("limit-exceeded");
        try {
          if (await cert.verify(parent.cert)) verified.push(parent);
        } catch {
          unresolved = "indeterminate";
        }
      }
      if (verified.length > 1) return stop("ambiguous");
      if (unresolved) return stop(unresolved);
      const parent = verified[0];
      if (!parent) return stop("signature-mismatch");
      if (parent === child) return stop("self-signed-end");
      if (seen.has(parent)) return stop("cycle");
      if (certificates.length >= maxDepth) return stop("limit-exceeded");

      certificates.push(await inspectCertificate(parent.cert, parent.bytes.slice()));
      seen.add(parent);
      child = parent;
    }
  } catch {
    return stop("indeterminate");
  }
}
