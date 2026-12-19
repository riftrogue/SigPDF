import { BitString, Constructed, fromDER, GeneralizedTime, Integer, OctetString, Primitive } from "asn1js";
import {
  CryptoEngine, CRLDistributionPoints, AuthorityKeyIdentifier, BasicOCSPResponse, CertID, getCrypto, OCSPResponse, RelativeDistinguishedNames,
  type Certificate, type CertificateRevocationList, type OtherRevocationInfoFormat,
} from "pkijs";
import { permitsOcsp } from "../trust/validate.ts";
import { digest, signatureAlgorithm, supportedLink } from "../crypto/algorithms.ts";
import type { RevocationCheck } from "../types.ts";

import { freshness, type Observation, type Schedule } from "./freshness.ts";

type Status = RevocationCheck["status"];

// Local freshness policy in addition to the issuer's nextUpdate.
function current(start: Date, end: Date | undefined, now: Date, issuer: Certificate, maxAgeHours = 168) {
  return end && issuer.notBefore.value <= start && start <= now && now < end &&
    now.getTime() - start.getTime() <= maxAgeHours * 3600000;
}

function allows(issuer: Certificate, mask: number) {
  const usage = issuer.extensions?.find(ext => ext.extnID === "2.5.29.15");
  if (!usage) return true;
  const bits = usage.parsedValue;
  return bits instanceof BitString && !!((bits.valueBlock.valueHexView[0] ?? 0) & mask);
}

export async function authenticateCrl(
  crl: CertificateRevocationList, issuer: Certificate, now: Date,
  rule: Schedule | number, observation: Observation,
): Promise<Status> {
  if (!crl.issuer.isEqual(issuer.subject.valueBeforeDecode)) return "unrelated";
  const extensions = crl.crlExtensions?.extensions ?? [];
  // Direct complete lists only. Exclude delta, indirect and partitioned scopes.
  if (crl.version !== 1 || extensions.length !== 2 || extensions.some(ext => ext.critical) ||
      !extensions.some(ext => ext.extnID === "2.5.29.35") ||
      !extensions.some(ext => ext.extnID === "2.5.29.20") ||
      crl.revokedCertificates?.some(entry => entry.crlEntryExtensions)) return "unsupported";
  const number = extensions.find(ext => ext.extnID === "2.5.29.20")!.parsedValue;
  if (!(number instanceof Integer) || number.valueBlock.valueHexView.length > 20 ||
      ((number.valueBlock.valueHexView[0] ?? 255) & 128)) return "unsupported";
  const key = issuer.extensions?.find(ext => ext.extnID === "2.5.29.14")?.parsedValue;
  const authority = extensions.find(ext => ext.extnID === "2.5.29.35")!.parsedValue;
  if (!(key instanceof OctetString) || !key.valueBlock.valueHexView.length ||
      !(authority instanceof AuthorityKeyIdentifier) || !authority.keyIdentifier) return "unsupported";
  if (authority.authorityCertIssuer || authority.authorityCertSerialNumber) {
    const names = authority.authorityCertIssuer;
    if (names?.length !== 1 || names[0]?.type !== 4 ||
        !(names[0].value instanceof RelativeDistinguishedNames) ||
        !names[0].value.isEqual(issuer.issuer.valueBeforeDecode) ||
        !authority.authorityCertSerialNumber?.isEqual(issuer.serialNumber)) return "unsupported";
  }
  if (!authority.keyIdentifier.isEqual(key)) return "unrelated";
  if (!allows(issuer, 0x02) || !crl.signature.isEqual(crl.signatureAlgorithm) ||
      crl.signatureValue.valueBlock.unusedBits ||
      !signatureAlgorithm(crl.signatureAlgorithm, issuer.subjectPublicKeyInfo.algorithm,
        crl.signatureValue.valueBlock.valueHexView) ||
      !await crl.verify({ issuerCertificate: issuer })) return "unverified";
  const start = crl.thisUpdate.value;
  if (!(issuer.notBefore.value <= start && start <= issuer.notAfter.value)) return "unverified";
  const end = crl.nextUpdate?.value;
  const engine = getCrypto(true);
  if (!(engine instanceof CryptoEngine)) return "unverified";
  const hash = await engine.digest("SHA-256", new Uint8Array(crl.tbsView));
  observation.crl = {
    number: number.toBigInt().toString(), thisUpdate: start.toISOString(), nextUpdate: end?.toISOString() ?? null,
    tbsDigest: Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, "0")).join(""),
    freshness: freshness(start, end, now, rule),
  };
  return observation.crl.freshness === "fresh" ? "good" : "stale";
}

export async function checkCrl(
  crl: CertificateRevocationList, subject: Certificate, issuer: Certificate, now: Date,
  scan?: () => Status, rule: Schedule | number = 168, observation: Observation = {},
): Promise<Status> {
  if (!crl.issuer.isEqual(issuer.subject.valueBeforeDecode)) return "unrelated";
  if (!subject.issuer.isEqual(issuer.subject)) return "unrelated";
  // Unpartitioned issuer-wide CRLs only. Never dereference a distribution point.
  const points = subject.extensions?.find(ext => ext.extnID === "2.5.29.31");
  if (subject.extensions?.some(ext => ext.extnID === "2.5.29.46") ||
      (points && (!(points.parsedValue instanceof CRLDistributionPoints) ||
        !points.parsedValue.distributionPoints.length ||
        points.parsedValue.distributionPoints.some(p => p.reasons || p.cRLIssuer ||
          !Array.isArray(p.distributionPoint) || !p.distributionPoint.length)))) return "unsupported";
  const state = await authenticateCrl(crl, issuer, now, rule, observation);
  if (state !== "good") return state;
  const start = crl.thisUpdate.value;
  if (scan) return scan();
  const entries = crl.revokedCertificates?.filter(e => e.userCertificate.isEqual(subject.serialNumber)) ?? [];
  if (entries.length > 1) return "unsupported";
  if (entries.length) return entries[0]!.revocationDate.value <= start ? "revoked" : "unknown";
  return start >= subject.notBefore.value ? "good" : "unknown";
}

// RFC 6960 section 4.2.2.2.1. Without no-check the responder itself needs
// independent revocation evidence, which this offline profile cannot supply.
function noCheck(cert: Certificate) {
  const ext = cert.extensions?.find(e => e.extnID === "1.3.6.1.5.5.7.48.1.5");
  const der = ext?.extnValue.valueBlock.valueHexView;
  return !ext?.critical && der?.length === 2 && der[0] === 5 && der[1] === 0;
}

export async function checkOcsp(
  item: OtherRevocationInfoFormat, subject: Certificate, issuers: readonly Certificate[], now: Date,
): Promise<Status> {
  const issuer = issuers[0]!;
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
  const single = data.responses[0]!;
  const hash = digest(single.certID.hashAlgorithm);
  if (!hash || single.singleExtensions?.length) return "unsupported";
  const expected = new CertID();
  await expected.createForCertificate(subject, { issuerCertificate: issuer, hashAlgorithm: hash.name });
  // PKI.js hashes the issuer subject. Require the exact issuer name encoded in the target.
  if (!subject.issuer.isEqual(issuer.subject)) return "unsupported";
  if (!expected.isEqual(single.certID)) return "unrelated";
  const responder = data.responderID;
  let signer = issuer;
  if (!responder.isEqual(issuer.subject.valueBeforeDecode)) {
    const matches = basic.certs?.filter(cert => responder.isEqual(cert.subject.valueBeforeDecode)) ?? [];
    if (matches.length !== 1) return "unverified";
    signer = matches[0]!;
    if (!signer.issuer.isEqual(issuer.subject.valueBeforeDecode) ||
        !permitsOcsp(signer, issuers) || !supportedLink(signer, issuer) ||
        !await signer.verify(issuer)) return "unverified";
    if (!noCheck(signer)) return "unsupported";
    if (!(signer.notBefore.value <= data.producedAt && data.producedAt <= now &&
          now <= signer.notAfter.value)) return "stale";
  }
  if (!allows(signer, 0x80) || basic.signature.valueBlock.unusedBits ||
      !signatureAlgorithm(basic.signatureAlgorithm, signer.subjectPublicKeyInfo.algorithm,
        basic.signature.valueBlock.valueHexView) ||
      !await getCrypto(true).verifyWithPublicKey(data.tbsView.slice(), basic.signature,
        signer.subjectPublicKeyInfo, basic.signatureAlgorithm)) return "unverified";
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
