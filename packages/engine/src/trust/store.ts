import { supportedLink } from "../crypto/algorithms.ts";
import { BitString, fromDER } from "asn1js";
import { BasicConstraints, Certificate } from "pkijs";
import { fingerprint } from "../certificates/inspect.ts";
import type { TrustStore, TrustStoreStatus } from "../types.ts";
import { bundled } from "./bundled.ts";

export type LocalAnchor = {
  cert: Certificate;
  bytes: Uint8Array;
  id: string;
  fingerprintSha256: string;
};

export type LoadedStore = { info: TrustStoreStatus; anchors: LocalAnchor[] };

function isRoot(cert: Certificate): boolean {
  const constraints = cert.extensions?.filter(e => e.extnID === "2.5.29.19") ?? [];
  const usage = cert.extensions?.filter(e => e.extnID === "2.5.29.15") ?? [];
  const basic = constraints[0]?.parsedValue;
  const bits = usage[0]?.parsedValue;
  // keyCertSign is bit 5, numbered from the most significant bit.
  return constraints.length === 1 && basic instanceof BasicConstraints && basic.cA &&
    (usage.length === 0 || (usage.length === 1 && bits instanceof BitString &&
      ((bits.valueBlock.valueHexView[0] ?? 0) & 0x04) !== 0)) &&
    cert.subject.typesAndValues.length > 0 && cert.issuer.isEqual(cert.subject.valueBeforeDecode);
}

/** Accept the whole pinned set or none of it. Only application configuration reaches here. */
async function load(store: TrustStore): Promise<LoadedStore> {
  const invalid: LoadedStore = { info: { status: "unavailable" }, anchors: [] };
  try {
    const { version, anchors } = store;
    if (typeof version !== "string" || !version.trim() || !Array.isArray(anchors) ||
        !anchors.length || anchors.length > 16) return invalid;
    const ids = new Set<string>();
    const pins = new Set<string>();
    const entries = anchors.map(({ id, certificate, fingerprintSha256 }) => {
      if (typeof id !== "string" || !id.trim() || ids.has(id) || pins.has(fingerprintSha256) ||
          !(certificate instanceof Uint8Array) || !certificate.length || certificate.length > 16384) {
        throw new Error("Invalid anchor");
      }
      ids.add(id);
      pins.add(fingerprintSha256);
      return { id, fingerprintSha256, bytes: new Uint8Array(certificate) };
    });
    const checked: LocalAnchor[] = [];
    for (const entry of entries) {
      const { bytes, fingerprintSha256 } = entry;
      if (typeof fingerprintSha256 !== "string" || await fingerprint(bytes) !== fingerprintSha256) {
        return invalid;
      }
      const decoded = fromDER(bytes, { maxDepth: 32, maxNodes: 1024 });
      if (decoded.offset !== bytes.length) return invalid;
      const cert = new Certificate({ schema: decoded.result });
      if (!isRoot(cert) || !supportedLink(cert, cert) || !(await cert.verify(cert))) return invalid;
      checked.push({ ...entry, cert });
    }
    return { info: { status: "loaded", version }, anchors: checked };
  } catch {
    return invalid;
  }
}

let defaults: Promise<LoadedStore> | undefined;

export function loadTrustStore(store?: TrustStore | null): Promise<LoadedStore> {
  if (store === null) return Promise.resolve({ info: { status: "disabled" }, anchors: [] });
  if (store !== undefined) return load(store);
  return defaults ??= load(bundled);
}
