import { namedCurve } from "../crypto/algorithms.ts";
import { CertificatePolicies, CRLDistributionPoints, InfoAccess, CryptoEngine, getCrypto, RSAPublicKey, type Certificate, type RelativeDistinguishedNames } from "pkijs";
import type { NameAttribute, CertificateDetails } from "../types.ts";

function attributes(name: RelativeDistinguishedNames): NameAttribute[] {
  return name.typesAndValues.map(({ type, value }) => ({
    oid: type,
    value: typeof value.valueBlock.value === "string" ? value.valueBlock.value : null,
  }));
}

function hex(bytes: Uint8Array, separator = ""): string {
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join(separator).toUpperCase();
}

function keyDetails(cert: Certificate): CertificateDetails["publicKey"] {
  const info = cert.subjectPublicKeyInfo;
  const key = info.parsedKey;
  const oid = info.algorithm.algorithmId;
  const curve = namedCurve(info.algorithm);
  if (curve) return { oid, algorithm: "EC", curve };
  if (!(key instanceof RSAPublicKey)) return { oid, algorithm: "unsupported" };
  const modulus = key.modulus.valueBlock.valueHexView;
  const first = modulus.findIndex(b => b !== 0);
  return {
    oid,
    algorithm: "RSA",
    modulusBits: first < 0 ? null : (modulus.length - first - 1) * 8 + 32 - Math.clz32(modulus[first]!),
    exponentHex: hex(key.publicExponent.valueBlock.valueHexView),
  };
}

export async function fingerprint(bytes: Uint8Array<ArrayBuffer>): Promise<string | null> {
  try {
    const engine = getCrypto(true);
    if (engine instanceof CryptoEngine) {
      const digest = await engine.digest("SHA-256", bytes);
      return hex(new Uint8Array(digest), ":");
    }
  } catch {
    // Missing digest support cannot establish a fingerprint.
  }
  return null;
}

/** Describe the embedded certificate without authenticating its claims. */
export async function inspectCertificate(cert: Certificate, certificate: Uint8Array<ArrayBuffer>): Promise<CertificateDetails> {
  const subject = attributes(cert.subject);
  const serial = cert.serialNumber.valueBlock.valueHexView;
  const extension = (id: string) => cert.extensions?.find(ext => ext.extnID === id)?.parsedValue;
  const crl = extension("2.5.29.31");
  const access = extension("1.3.6.1.5.5.7.1.1");
  const policies = extension("2.5.29.32");
  return {
    certificate,
    commonName: subject.find(a => a.oid === "2.5.4.3")?.value ?? null,
    subject,
    issuer: attributes(cert.issuer),
    serialNumberHex: hex(serial.length > 1 && serial[0] === 0 ? serial.subarray(1) : serial),
    notBefore: cert.notBefore.value.toISOString(),
    notAfter: cert.notAfter.value.toISOString(),
    publicKey: keyDetails(cert),
    fingerprintSha256: await fingerprint(certificate),
    discovery: {
      crlUri: crl instanceof CRLDistributionPoints && crl.distributionPoints.some(point =>
        Array.isArray(point.distributionPoint) && point.distributionPoint.some(name => name.type === 6)),
      ocspUri: access instanceof InfoAccess && access.accessDescriptions.some(item =>
        item.accessMethod === "1.3.6.1.5.5.7.48.1" && item.accessLocation.type === 6),
      policyOids: policies instanceof CertificatePolicies ? policies.certificatePolicies.map(p => p.policyIdentifier) : [],
    },
  };
}
