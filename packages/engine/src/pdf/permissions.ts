import { changedKeys, compareUpdates } from "./changes.ts";
import type { RevisionAnalysis } from "../types.ts";
import { dictionary, readSection, readUpdates, reference, requireValue, type Dict, type Value } from "./classic.ts";
import type { Candidate } from "./signatures.ts";

type Policy = NonNullable<RevisionAnalysis["policy"]>;

function literal(value: Value | undefined): string {
  requireValue(typeof value === "string" && value.startsWith("(") && value.endsWith(")"));
  return value.slice(1, -1);
}

function policyFor(sig: Dict, catalog: Dict, signatureRef: string, root: string): Policy {
  const references = sig["/Reference"];
  requireValue(Array.isArray(references) && references.length > 0 && references.length <= 2);
  const policy: Policy = {};
  for (const entry of references) {
    const ref = dictionary(entry);
    const params = dictionary(ref["/TransformParams"]);
    requireValue(!ref["/Type"] || ref["/Type"] === "/SigRef");
    requireValue(!params["/Type"] || params["/Type"] === "/TransformParams");
    requireValue(!params["/V"] || params["/V"] === "/1.2");
    if (ref["/TransformMethod"] === "/DocMDP") {
      requireValue(!policy.docMDP && dictionary(catalog["/Perms"])["/DocMDP"] === signatureRef);
      const p = params["/P"] ?? "2";
      requireValue(p === "1" || p === "2" || p === "3");
      policy.docMDP = p === "1" ? 1 : p === "2" ? 2 : 3;
    } else {
      requireValue(ref["/TransformMethod"] === "/FieldMDP" && !policy.fieldMDP && ref["/Data"] === root);
      const action = params["/Action"];
      const names = params["/Fields"];
      if (action === "/All") {
        requireValue(names === undefined);
        policy.fieldMDP = { action: "All", fields: [] };
      } else {
        requireValue((action === "/Include" || action === "/Exclude") && Array.isArray(names));
        policy.fieldMDP = { action: action === "/Include" ? "Include" : "Exclude", fields: names.map(literal) };
      }
    }
  }
  return policy;
}

/** Compare the signed revision with every supported update, independent of trust. */
export function checkPermissions(bytes: Uint8Array, item: Candidate, result: RevisionAnalysis): void {
  if (item.status !== "extracted" || result.coverage !== "earlier-revision" || !item.laterUpdates) return;
  try {
    const [, start, offset, length] = item.byteRange;
    const end = offset + length;
    const base = readSection(bytes, 0, end, start);
    const sig = base.signature;
    requireValue(sig && !base.trailer["/Prev"]);
    const encrypted = !!base.trailer["/Encrypt"];
    requireValue(JSON.stringify(sig["/ByteRange"]) === JSON.stringify(item.byteRange.map(String)));
    requireValue(typeof sig["/Contents"] === "string" && sig["/Contents"].length === offset - start);
    requireValue(sig["/SubFilter"] === "/" + item.subFilter);
    const root = reference(base.trailer["/Root"]);
    const catalog = dictionary(base.objects.get(root));
    requireValue(catalog["/Type"] === "/Catalog");
    const updates = readUpdates(bytes, base, item.laterUpdates);
    const edits = compareUpdates(base, catalog, updates);
    result.changes = edits.map(({ update, objectRef, kind }) => ({ update, objectRef, kind }));

    if (!sig["/Reference"]) return;
    const acro = catalog["/AcroForm"];
    const form = dictionary(typeof acro === "string" ? base.objects.get(reference(acro)) : acro);
    const fields = form["/Fields"];
    requireValue(Array.isArray(fields) && !form["/XFA"]);
    let signatureRef: string | undefined;
    const names = new Map<string, string>();
    for (const field of fields) {
      const id = reference(field);
      const obj = dictionary(base.objects.get(id));
      requireValue(!obj["/Kids"] && !obj["/Parent"]);
      if (obj["/FT"] === "/Sig") {
        requireValue(!signatureRef && !obj["/Lock"]);
        signatureRef = reference(obj["/V"]);
        requireValue(base.objects.get(signatureRef) === sig);
      } else if (!encrypted) {
        const name = literal(obj["/T"]);
        requireValue(name && !name.includes(".") && !names.has(name));
        names.set(name, id);
      }
    }
    requireValue(signatureRef && (!sig["/Type"] || sig["/Type"] === "/Sig"));
    const policy = policyFor(sig, catalog, signatureRef, root);
    if (catalog["/Perms"]) {
      const perms = dictionary(catalog["/Perms"]);
      requireValue(policy.docMDP && Object.keys(perms).length === 1);
    }
    const lock = policy.fieldMDP;
    requireValue(!lock || lock.fields.every(name => names.has(name)));
    result.policy = policy;

    // Ciphertext changes can be caused by a fresh IV. Never infer a field edit
    // or a permitted update from encrypted string or stream bytes.
    let unknown = encrypted || updates.some(update =>
      changedKeys(base.trailer, update.trailer).some(key => key !== "/Prev"));
    let filled = false;
    for (const { objectRef: id, before, after, kind, keys: changes } of edits) {
      if (!before) { unknown = true; continue; }
      const name = [...names].find(([, ref]) => ref === id)?.[0];
      if (name && kind === "field-value") {
        const locked = lock && (lock.action === "All" ||
          lock.fields.includes(name) === (lock.action === "Include"));
        if (locked || policy.docMDP === 1) {
          result.modificationPermission = "prohibited";
          return;
        }
        if (changes.length === 1 && policy.docMDP && !before["/Ff"] && !before["/AA"] &&
            !before["/A"] && !before["/MaxLen"] && !before["/RV"] &&
            (!before["/V"] || (typeof before["/V"] === "string" && before["/V"].startsWith("("))) &&
            typeof after["/V"] === "string" && after["/V"].startsWith("(")) {
          filled = true;
          continue;
        }
      }
      if (policy.docMDP && before["/Type"] === "/Page" &&
          (kind === "page-geometry" || (kind === "page-content" && changes.includes("/Contents")))) {
        result.modificationPermission = "prohibited";
        return;
      }
      unknown = true;
    }
    if (filled && !unknown) result.modificationPermission = "permitted";
  } catch {
    // No permission conclusion for unsupported syntax or incomplete object history.
  }
}
