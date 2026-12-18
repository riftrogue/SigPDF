import { BitString, Constructed, fromDER, GeneralizedTime, Integer, OctetString, Primitive } from "asn1js";
import {
  AuthorityKeyIdentifier, BasicOCSPResponse, CertID, getCrypto, OCSPResponse, RelativeDistinguishedNames,
  type Certificate, type CertificateRevocationList, type OtherRevocationInfoFormat,
} from "pkijs";
import { digest, signatureAlgorithm } from "../crypto/algorithms.ts";
import type { RevocationCheck } from "../types.ts";

type Status = RevocationCheck["status"];

// Local freshness policy in addition to the issuer's nextUpdate.
function current(start: Date, end: Date | undefined, now: Date, issuer: Certificate) {
  return end && issuer.notBefore.value <= start && start <= now && now < end &&
    now.getTime() - start.getTime() <= 7 * 86400000;
}

function allows(issuer: Certificate, mask: number) {
  const usage = issuer.extensions?.find(ext => ext.extnID === "2.5.29.15");
  if (!usage) return true;
  const bits = usage.parsedValue;
  return bits instanceof BitString && !!((bits.valueBlock.valueHexView[0] ?? 0) & mask);
}

export async function checkCrl(
  crl: CertificateRevocationList, subject: Certificate, issuer: Certificate, now: Date,
): Promise<Status> {
  if (!crl.issuer.isEqual(issuer.subject.valueBeforeDecode)) return "unrelated";
  const extensions = crl.crlExtensions?.extensions ?? [];
  // Direct complete lists only. Exclude delta, indirect and partitioned scopes.
  if (crl.version !== 1 || extensions.length !== 2 || extensions.some(ext => ext.critical) ||
      !extensions.some(ext => ext.extnID === "2.5.29.35") ||
      !extensions.some(ext => ext.extnID === "2.5.29.20") ||
      subject.extensions?.some(ext => ext.extnID === "2.5.29.46") ||
      crl.revokedCertificates?.some(entry => entry.crlEntryExtensions)) return "unsupported";
  const number = extensions.find(ext => ext.extnID === "2.5.29.20")!.parsedValue;
  if (!(number instanceof Integer) || number.valueBlock.valueHexView.length > 20 ||
      ((number.valueBlock.valueHexView[0] ?? 255) & 128)) return "unsupported";
  const key = issuer.extensions?.find(ext => ext.extnID === "2.5.29.14")?.parsedValue;
  const authority = extensions.find(ext => ext.extnID === "2.5.29.35")!.parsedValue;
  if (!(key instanceof OctetString) || !key.valueBlock.valueHexView.length ||
      !(authority instanceof AuthorityKeyIdentifier) || !authority.keyIdentifier ||
      authority.authorityCertIssuer || authority.authorityCertSerialNumber) return "unsupported";
  if (!authority.keyIdentifier.isEqual(key)) return "unrelated";
  if (!allows(issuer, 0x02) || !crl.signature.isEqual(crl.signatureAlgorithm) ||
      crl.signatureValue.valueBlock.unusedBits ||
      !signatureAlgorithm(crl.signatureAlgorithm, issuer.subjectPublicKeyInfo.algorithm,
        crl.signatureValue.valueBlock.valueHexView) ||
      !await crl.verify({ issuerCertificate: issuer })) return "unverified";
  const start = crl.thisUpdate.value;
  if (!current(start, crl.nextUpdate?.value, now, issuer)) return "stale";
  const entries = crl.revokedCertificates?.filter(e => e.userCertificate.isEqual(subject.serialNumber)) ?? [];
  if (entries.length > 1) return "unsupported";
  if (entries.length) return entries[0]!.revocationDate.value <= start ? "revoked" : "unknown";
  return start >= subject.notBefore.value ? "good" : "unknown";
}

export async function checkOcsp(
  item: OtherRevocationInfoFormat, subject: Certificate, issuer: Certificate, now: Date,
): Promise<Status> {
  const response = new OCSPResponse({ schema: item.otherRevInfo });
  const body = response.responseBytes;
  if (response.responseStatus.valueBlock.valueDec !== 0 || body?.responseType !== "1.3.6.1.5.5.7.48.1.1" ||
      body.response.idBlock.isConstructed) return "unsupported";
  const bytes = body.response.valueBlock.valueHexView;
  const decoded = fromDER(bytes, { maxDepth: 16, maxNodes: 512 });
  if (decoded.offset !== bytes.length) return "unverified";
  const basic = new BasicOCSPResponse({ schema: decoded.result });
  const data = basic.tbsResponseData;
  if (!(data.responderID instanceof RelativeDistinguishedNames) || data.responses.length !== 1 ||
      data.responseExtensions?.length || (data.version ?? 0) !== 0) return "unsupported";
  if (!data.responderID.isEqual(issuer.subject.valueBeforeDecode)) return "unrelated";
  const single = data.responses[0]!;
  const hash = digest(single.certID.hashAlgorithm);
  if (!hash || single.singleExtensions?.length) return "unsupported";
  const expected = new CertID();
  await expected.createForCertificate(subject, { issuerCertificate: issuer, hashAlgorithm: hash.name });
  // PKI.js hashes the issuer subject. Require the exact issuer name encoded in the target.
  if (!subject.issuer.isEqual(issuer.subject.valueBeforeDecode)) return "unsupported";
  if (!expected.isEqual(single.certID)) return "unrelated";
  // Verify directly with the path issuer. Ignore responder-supplied certificates.
  if (!allows(issuer, 0x80) || basic.signature.valueBlock.unusedBits ||
      !signatureAlgorithm(basic.signatureAlgorithm, issuer.subjectPublicKeyInfo.algorithm,
        basic.signature.valueBlock.valueHexView) ||
      !await getCrypto(true).verifyWithPublicKey(data.tbsView.slice(), basic.signature,
        issuer.subjectPublicKeyInfo, basic.signatureAlgorithm)) return "unverified";
  if (!current(single.thisUpdate, single.nextUpdate, now, issuer) ||
      !(single.thisUpdate <= data.producedAt && data.producedAt <= now)) return "stale";
  const status = single.certStatus;
  if (status instanceof Primitive && !status.valueBlock.valueHexView.length) {
    if (status.idBlock.tagNumber === 2) return "unknown";
    if (status.idBlock.tagNumber === 0 && single.thisUpdate >= subject.notBefore.value) return "good";
  }
  if (status instanceof Constructed && status.idBlock.tagNumber === 1) {
    const date = status.valueBlock.value[0];
    if (date instanceof GeneralizedTime && date.toDate() <= single.thisUpdate) return "revoked";
  }
  return "unsupported";
}
