import { Constructed, fromDER, Integer, Null, ObjectIdentifier, Sequence } from "asn1js";
import { AlgorithmIdentifier, RSASSAPSSParams, type Certificate } from "pkijs";
import type { SignatureAlgorithm } from "../types.ts";

const rsa = "1.2.840.113549.1.1.1";
const pss = "1.2.840.113549.1.1.10";
const mgf1 = "1.2.840.113549.1.1.8";
const ec = "1.2.840.10045.2.1";

const hashes = [
  { name: "SHA-256", size: 32, oid: "2.16.840.1.101.3.4.2.1", rsa: "1.2.840.113549.1.1.11", ec: "1.2.840.10045.4.3.2" },
  { name: "SHA-384", size: 48, oid: "2.16.840.1.101.3.4.2.2", rsa: "1.2.840.113549.1.1.12", ec: "1.2.840.10045.4.3.3" },
  { name: "SHA-512", size: 64, oid: "2.16.840.1.101.3.4.2.3", rsa: "1.2.840.113549.1.1.13", ec: "1.2.840.10045.4.3.4" },
] as const;

function noParameters(alg: AlgorithmIdentifier) {
  return alg.algorithmParams === undefined || alg.algorithmParams instanceof Null;
}

export function digest(alg: AlgorithmIdentifier) {
  return noParameters(alg) ? hashes.find(h => h.oid === alg.algorithmId) : undefined;
}

export function namedCurve(key: AlgorithmIdentifier) {
  if (key.algorithmId !== ec || !(key.algorithmParams instanceof ObjectIdentifier)) return;
  switch (key.algorithmParams.valueBlock.toString()) {
    case "1.2.840.10045.3.1.7": return "P-256";
    case "1.3.132.0.34": return "P-384";
    case "1.3.132.0.35": return "P-521";
  }
}

// PKI.js converts DER integers to fixed-width Web Crypto input. Reject negative,
// oversized or trailing values before that conversion.
function ecSignature(bytes: Uint8Array, width: number): boolean {
  if (bytes.length > 2 * width + 10) return false;
  const { result, offset } = fromDER(bytes, { maxDepth: 2, maxNodes: 3 });
  if (offset !== bytes.length || !(result instanceof Sequence)) return false;
  const parts = result.valueBlock.value;
  return parts.length === 2 && parts.every(part => {
    if (!(part instanceof Integer)) return false;
    const value = part.valueBlock.valueHexView;
    return value[0]! < 128 && value.some(b => b !== 0) &&
      value.length <= width + (value[0] === 0 ? 1 : 0);
  });
}

function pssDigest(alg: AlgorithmIdentifier) {
  if (!(alg.algorithmParams instanceof Sequence)) return;
  // The supported SHA-2 profile requires explicit hash, mask and salt. Reject
  // duplicate or unrecognized fields before applying ASN.1 defaults.
  const fields = alg.algorithmParams.valueBlock.value;
  if (fields.length < 3 || fields.length > 4 || !fields.every((field, i) =>
    field instanceof Constructed && field.idBlock.tagClass === 3 &&
    field.idBlock.tagNumber === i && field.valueBlock.value.length === 1)) return;
  const params = new RSASSAPSSParams({ schema: alg.algorithmParams });
  const hash = digest(params.hashAlgorithm);
  const mask = params.maskGenAlgorithm;
  if (!hash || mask.algorithmId !== mgf1 || !(mask.algorithmParams instanceof Sequence) ||
      params.saltLength !== hash.size || params.trailerField !== 1) return;
  // Web Crypto derives MGF1's digest from the signature hash.
  if (digest(new AlgorithmIdentifier({ schema: mask.algorithmParams })) !== hash) return;
  return hash;
}

/** A generic rsaEncryption signature identifier is accepted only with a CMS digest. */
export function signatureAlgorithm(
  alg: AlgorithmIdentifier, key: AlgorithmIdentifier, signature: Uint8Array,
  cmsDigest?: AlgorithmIdentifier,
): SignatureAlgorithm | undefined {
  try {
    const oid = alg.algorithmId;
    const expected = cmsDigest && digest(cmsDigest);
    if (cmsDigest && !expected) return;
    const hash = oid === rsa ? expected : oid === pss ? pssDigest(alg) :
      hashes.find(h => h.rsa === oid || h.ec === oid);
    if (!hash || (expected && expected !== hash)) return;
    if (oid === hash.ec) {
      const curve = namedCurve(key);
      if (!curve || alg.algorithmParams !== undefined ||
          !ecSignature(signature, curve === "P-256" ? 32 : curve === "P-384" ? 48 : 66)) return;
      return { scheme: "ECDSA", hash: hash.name };
    }
    if (key.algorithmId !== rsa || !noParameters(key)) return;
    if (oid === pss) return { scheme: "RSA-PSS", hash: hash.name };
    if (noParameters(alg)) return { scheme: "RSASSA-PKCS1-v1_5", hash: hash.name };
  } catch {
    return undefined;
  }
}

export function supportedLink(child: Certificate, issuer: Certificate): boolean {
  return child.signature.isEqual(child.signatureAlgorithm) &&
    child.signatureValue.valueBlock.unusedBits === 0 &&
    !!signatureAlgorithm(child.signatureAlgorithm, issuer.subjectPublicKeyInfo.algorithm,
      child.signatureValue.valueBlock.valueHexView);
}
