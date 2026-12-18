import { Constructed, fromDER, Integer, OctetString, Sequence } from "asn1js";
import { AlgorithmIdentifier, CryptoEngine, getCrypto, type SignerInfo } from "pkijs";
import type { EmbeddedCertificate } from "../certificates/chain.ts";
import { digest } from "../crypto/algorithms.ts";
import type { IntegrityResult } from "../types.ts";

const legacy = "1.2.840.113549.1.9.16.2.12";
const v2 = "1.2.840.113549.1.9.16.2.47";
type Binding = NonNullable<IntegrityResult["certificateBinding"]>;

// RFC 5035 section 4. One signed ESSCertIDv2, no additional policy or path restrictions.
export async function checkBinding(signer: SignerInfo, leaf: EmbeddedCertificate): Promise<Binding> {
  const attrs = signer.signedAttrs?.attributes ?? [];
  if (attrs.some(a => a.type === legacy)) return "unsupported";
  const matches = attrs.filter(a => a.type === v2);
  if (!matches.length) return "missing";
  if (matches.length !== 1 || matches[0]!.values.length !== 1) return "unsupported";
  const value = matches[0]!.values[0];
  if (!(value instanceof Sequence)) return "unsupported";
  const bytes = value.valueBeforeDecodeView;
  const decoded = fromDER(bytes, { maxDepth: 16, maxNodes: 128 });
  if (decoded.offset !== bytes.length || !(decoded.result instanceof Sequence)) return "unsupported";
  const outer = decoded.result.valueBlock.value;
  const certs = outer[0];
  if (outer.length !== 1 || !(certs instanceof Sequence) || certs.valueBlock.value.length !== 1) return "unsupported";
  const id = certs.valueBlock.value[0];
  if (!(id instanceof Sequence)) return "unsupported";
  const fields = id.valueBlock.value;
  const explicit = fields[0] instanceof Sequence;
  let hash: { name: string; size: number } = { name: "SHA-256", size: 32 };
  if (explicit) {
    try {
      const algorithm = digest(new AlgorithmIdentifier({ schema: fields[0] }));
      if (!algorithm) return "unsupported";
      hash = algorithm;
    } catch {
      return "unsupported";
    }
  }
  const index = explicit ? 1 : 0;
  const pin = fields[index];
  if (!(pin instanceof OctetString) || pin.idBlock.isConstructed ||
      pin.valueBlock.valueHexView.length !== hash.size || fields.length > index + 2) return "unsupported";
  const issuer = fields[index + 1];
  if (issuer !== undefined) {
    if (!(issuer instanceof Sequence) || issuer.valueBlock.value.length !== 2) return "unsupported";
    const [names, serial] = issuer.valueBlock.value;
    if (!(names instanceof Sequence) || names.valueBlock.value.length !== 1 || !(serial instanceof Integer)) {
      return "unsupported";
    }
    const name = names.valueBlock.value[0];
    if (!(name instanceof Constructed) || name.idBlock.tagClass !== 3 || name.idBlock.tagNumber !== 4 ||
        name.valueBlock.value.length !== 1 || !(name.valueBlock.value[0] instanceof Sequence)) return "unsupported";
    if (!leaf.cert.serialNumber.isEqual(serial) ||
        !leaf.cert.issuer.isEqual(name.valueBlock.value[0].valueBeforeDecodeView.slice().buffer)) return "mismatch";
  }
  const engine = getCrypto(true);
  if (!(engine instanceof CryptoEngine)) return "indeterminate";
  const actual = new Uint8Array(await engine.digest(hash.name, leaf.bytes.slice()));
  return actual.every((byte, i) => pin.valueBlock.valueHexView[i] === byte) ? "matched" : "mismatch";
}
