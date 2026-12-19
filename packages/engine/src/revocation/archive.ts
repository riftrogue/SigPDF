import type { Observation, Schedule } from "./freshness.ts";
import { fromDER, Integer, Sequence, ObjectIdentifier, OctetString, Enumerated, GeneralizedTime } from "asn1js";
import { CertificateRevocationList, RevokedCertificate, type Certificate } from "pkijs";
import { framing } from "../cms/archive.ts";
import type { RevocationCheck } from "../types.ts";
import { checkCrl } from "./issuer.ts";

type Status = RevocationCheck["status"];

function decode(bytes: Uint8Array) {
  const result = fromDER(bytes, { maxDepth: 12, maxNodes: 128 });
  if (result.offset !== bytes.length) throw new Error("Invalid CRL field");
  return result.result;
}

// RFC 5280 §5.3. Only non-critical reasonCode and invalidityDate. In
// particular, removeFromCRL is a delta-list operation and cannot be ignored.
function supportedEntryExtensions(value: unknown): boolean {
  if (!(value instanceof Sequence) || !value.valueBlock.value.length) return false;
  const seen = new Set<string>();
  for (const field of value.valueBlock.value) {
    if (!(field instanceof Sequence) || field.valueBlock.value.length !== 2) return false;
    const [oid, octets] = field.valueBlock.value;
    if (!(oid instanceof ObjectIdentifier) || !(octets instanceof OctetString)) return false;
    const id = oid.valueBlock.toString();
    if (seen.has(id)) return false;
    seen.add(id);
    const item = decode(octets.valueBlock.valueHexView);
    if (id === "2.5.29.21") {
      if (!(item instanceof Enumerated) || item.valueBlock.valueHexView.length !== 1 ||
          ![0, 1, 2, 3, 4, 5, 6, 9, 10].includes(item.valueBlock.valueDec)) return false;
    } else if (id === "2.5.29.24") {
      if (!(item instanceof GeneralizedTime) || !Number.isFinite(item.toDate().getTime())) return false;
    } else return false;
  }
  return true;
}

// Retain one entry at a time. Never conclude absence from a partial scan.
export function scanEntries(bytes: Uint8Array, subject: Certificate | undefined, start: Date, maxEntries: number): Status {
  const { span } = framing(bytes);
  let count = 0;
  let revoked = false;
  for (let offset = 0; offset < bytes.length;) {
    if (++count > maxEntries) return "unsupported";
    const entry = span(offset, bytes.length);
    if (entry.tag !== 0x30 || entry.end - offset > 256) return "unsupported";
    const schema = decode(bytes.subarray(offset, entry.end));
    if (!(schema instanceof Sequence)) return "unsupported";
    const fields = schema.valueBlock.value;
    if (fields.length !== 2 && !(fields.length === 3 && supportedEntryExtensions(fields[2]))) return "unsupported";
    const serial = schema.valueBlock.value[0];
    if (!(serial instanceof Integer) || serial.valueBlock.valueHexView.length > 20 ||
        (serial.valueBlock.valueHexView[0]! & 128)) return "unsupported";
    const parsed = new RevokedCertificate({ schema });
    if (!(parsed.revocationDate.value <= start)) return "unknown";
    if (subject && serial.isEqual(subject.serialNumber)) {
      if (revoked) return "unsupported";
      revoked = true;
    }
    offset = entry.end;
  }
  if (!count) return "unsupported";
  if (revoked) return "revoked";
  return !subject || start >= subject.notBefore.value ? "good" : "unknown";
}

/** Decode bounded metadata separately from the potentially large revokedCertificates list. */
export function parseDirectCrl(bytes: Uint8Array) {
  const { span, children } = framing(bytes);
  const outer = span(0, bytes.length);
  const [tbs, algorithm, signature] = children(outer, 0x30, 3);
  if (outer.end !== bytes.length || !tbs || algorithm?.tag !== 0x30 || signature?.tag !== 3) return;
  // Direct v2 CRL with explicit nextUpdate and extensions, matching the issuer profile.
  const fields = children(tbs, 0x30, 7);
  const list = fields.length === 7 ? fields[5] : undefined;
  if (fields[0]?.tag !== 2 || fields[1]?.tag !== 0x30 || fields[2]?.tag !== 0x30 ||
      ![23, 24].includes(fields[3]?.tag ?? 0) || ![23, 24].includes(fields[4]?.tag ?? 0) ||
      (list && list.tag !== 0x30) || fields[fields.length - 1]?.tag !== 0xa0) return;
  const metadata = fields.filter(field => field !== list);
  if (metadata.length !== 6 || bytes.length - (list ? list.end - list.start : 0) > 16384) return;
  const header = new Sequence({ value: metadata.map(f => decode(bytes.subarray(f.start, f.end))) });
  // PKI.js verifies tbsView. Bind it to the entire original TBSCertList, including
  // all entries and the original tag and length, never to re-encoded metadata.
  header.valueBeforeDecodeView = bytes.subarray(tbs.start, tbs.end);
  const crl = new CertificateRevocationList({ schema: new Sequence({ value: [
    header, decode(bytes.subarray(algorithm.start, algorithm.end)),
    decode(bytes.subarray(signature.start, signature.end)),
  ] }) });
  return { crl, list };
}

export function readArchiveCrl(bytes: Uint8Array, maxEntries = 8192) {
  const parsed = parseDirectCrl(bytes);
  if (!parsed) return;
  const { crl, list } = parsed;
  return (subject: Certificate, issuer: Certificate, now: Date, rule: Schedule | number = 168, observation?: Observation) =>
    checkCrl(crl, subject, issuer, now, list ?
      () => scanEntries(bytes.subarray(list.body, list.end), subject, crl.thisUpdate.value, maxEntries) : undefined, rule, observation);
}

export type CrlReader = ReturnType<typeof readArchiveCrl>;

/** Keep one position per list, including malformed evidence. */
export function readCrl(bytes: Uint8Array): CrlReader {
  try { return readArchiveCrl(bytes); } catch { return undefined; }
}

/** Snapshot an untrusted, caller-supplied set before the first await. */
export function prepareIssuerCrls(lists: readonly Uint8Array[]): CrlReader[] | "limit-exceeded" {
  if (!Array.isArray(lists) || lists.length > 8) return "limit-exceeded";
  const readers: CrlReader[] = [];
  let remaining = 1024 * 1024;
  for (const bytes of lists) {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength > 512 * 1024 || bytes.byteLength > remaining) {
      return "limit-exceeded";
    }
    remaining -= bytes.byteLength;
    try { readers.push(readArchiveCrl(new Uint8Array(bytes), 16384)); } catch { readers.push(undefined); }
  }
  return readers;
}
