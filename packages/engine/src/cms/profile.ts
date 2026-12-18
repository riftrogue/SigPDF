import { Constructed, Sequence, ObjectIdentifier, OctetString } from "asn1js";
import { Certificate, type ContentInfo, type SignedData, type SignerInfo } from "pkijs";
import { maxCandidates, type EmbeddedCertificate } from "../certificates/chain.ts";

export const dataOid = "1.2.840.113549.1.7.1";

export function supportedAttributes(signer: SignerInfo, digestSize: number, contentType = dataOid): boolean {
  if (!signer.signedAttrs) return true;
  const attributes = signer.signedAttrs.attributes;
  function single(oid: string): unknown {
    const matches = attributes.filter(a => a.type === oid);
    if (matches.length === 1 && matches[0]?.values.length === 1) return matches[0].values[0];
    return undefined;
  }
  const type = single("1.2.840.113549.1.9.3");
  const digest = single("1.2.840.113549.1.9.4");
  return type instanceof ObjectIdentifier && type.valueBlock.toString() === contentType &&
    digest instanceof OctetString && !digest.idBlock.isConstructed &&
    digest.valueBlock.valueHexView.byteLength === digestSize;
}

// SignedData certificates are the optional [0] field after encapContentInfo.
function certificateSet(info: ContentInfo) {
  const set = info.content instanceof Sequence ? info.content.valueBlock.value[3] : undefined;
  if (set instanceof Constructed && set.idBlock.tagClass === 3 && set.idBlock.tagNumber === 0) return set;
}

// Count raw choices before PKI.js constructs X.509 objects or Web Crypto hashes PDF spans.
export function exceedsCertificateLimit(info: ContentInfo): boolean {
  return (certificateSet(info)?.valueBlock.value.length ?? 0) > maxCandidates;
}

// PKI.js preserves CertificateSet order. Retain the original encoded bytes for fingerprints.
export function embeddedCertificates(info: ContentInfo, cms: SignedData): EmbeddedCertificate[] {
  const set = certificateSet(info);
  if (!set) return [];
  const entries: EmbeddedCertificate[] = [];
  for (const [index, cert] of (cms.certificates ?? []).entries()) {
    const node = set.valueBlock.value[index];
    if (cert instanceof Certificate && node instanceof Sequence) {
      entries.push({ cert, bytes: node.valueBeforeDecodeView });
    }
  }
  return entries;
}
