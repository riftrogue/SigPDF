import { fromBER } from "asn1js";
import type { SignerInfo } from "pkijs";

export const adobeArchive = "1.2.840.113583.1.1.8";
const archiveOid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x2f, 1, 1, 8];
type Span = { start: number; tag: number; body: number; end: number };

// A bounded framing pass only. Unknown layouts go through the normal ASN1.js limits.
// Never search arbitrary certificate, signature or attribute payloads for an OID.
export function framing(bytes: Uint8Array) {
  function span(start: number, limit: number): Span {
    const tag = bytes[start]!;
    let body = start + 2;
    let size = bytes[start + 1]!;
    if (body > limit || (tag & 31) === 31) throw new Error();
    if (size >= 128) {
      const count = size - 128;
      if (!count || count > 3 || body + count > limit || !bytes[body]) throw new Error();
      size = 0;
      for (let i = 0; i < count; i++) size = size * 256 + bytes[body++]!;
      if (size < 128) throw new Error();
    }
    if (size > limit - body) throw new Error();
    return { start, tag, body, end: body + size };
  }
  function children(parent: Span, tag: number, max: number) {
    if (parent.tag !== tag) throw new Error();
    const result: Span[] = [];
    for (let pos = parent.body; pos < parent.end;) {
      if (result.length >= max) throw new Error();
      const entry = span(pos, parent.end);
      result.push(entry);
      pos = entry.end;
    }
    return result;
  }
  return { span, children };
}

function locateArchive(bytes: Uint8Array) {
  const { span, children } = framing(bytes);
  try {
    const content = children(span(0, bytes.length), 0x30, 2);
    const wrapper = children(content[1]!, 0xa0, 1);
    const signedData = children(wrapper[0]!, 0x30, 6);
    const signer = children(signedData[signedData.length - 1]!, 0x31, 1);
    const attrs = children(signer[0]!, 0x30, 7)[3]!;
    let archive: Span | undefined;
    let archiveCrls: Uint8Array[] = [];
    for (const attr of children(attrs, 0xa0, 32)) {
      const [oid, values] = children(attr, 0x30, 2);
      if (oid?.tag !== 6 || oid.end - oid.body !== archiveOid.length ||
          !archiveOid.every((b, i) => bytes[oid.body + i] === b)) continue;
      if (archive) return;
      archive = children(values!, 0x31, 1)[0];
      if (!archive) return;
      // Only the CRL-only archive layout. Keep views of the original issuer-signed bytes.
      const [crls] = children(archive, 0x30, 1);
      const [list] = children(crls!, 0xa0, 1);
      const entries = children(list!, 0x30, 8);
      if (!entries.length) return;
      archiveCrls = entries.map(entry => bytes.subarray(entry.start, entry.end));
      for (const entry of entries) {
        const [tbs, algorithm, signature] = children(entry, 0x30, 3);
        if (tbs?.tag !== 0x30 || algorithm?.tag !== 0x30 || signature?.tag !== 3) return;
      }
    }
    if (archive) return { attrs, archive, archiveCrls };
  } catch {
    return;
  }
}

export function decodeCms(bytes: Uint8Array) {
  const layout = locateArchive(bytes);
  const limits = { maxDepth: 32, maxNodes: 4096 };
  if (!layout) return { decoded: fromBER(bytes, limits) };

  const attrs = bytes.subarray(layout.attrs.start, layout.attrs.end);
  const archiveCrls = layout.archiveCrls;
  if (layout.archive.end - layout.archive.body < 16384) {
    return { decoded: fromBER(bytes, limits), attrs, archiveCrls };
  }

  // Treat just the archive value as opaque in a private parsing copy. ASN1.js
  // retains views, so restore the tag before PKI.js reads signedAttrs.
  const copy = new Uint8Array(bytes);
  copy[layout.archive.start] = 0x80;
  const decoded = fromBER(copy, { ...limits, copyInput: false });
  copy[layout.archive.start] = 0x30;
  return { decoded, attrs, archiveCrls };
}

// RFC 5652 section 5.4 requires the SET OF tag instead of IMPLICIT [0].
// Refuse to verify if the library's signature input differs anywhere else.
export function exactAttributes(signer: SignerInfo, attrs: Uint8Array) {
  const signed = signer.signedAttrs;
  if (!signed || signed.attributes.filter(a => a.type === adobeArchive).length !== 1) return false;
  const encoded = new Uint8Array(signed.encodedValue);
  return encoded.length === attrs.length && encoded[0] === 0x31 &&
    attrs.every((byte, index) => index === 0 || encoded[index] === byte);
}
