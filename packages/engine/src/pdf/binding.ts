import { dictionary, maxSectionBytes, readSection, reference, requireValue, type Value } from "./classic.ts";
import type { SignatureDecision } from "../types.ts";
import type { Candidate } from "./signatures.ts";

// Positive results are restricted to a single flat signature in a complete
// classic revision. PDF.js discovery and byte-range integrity alone cannot
// establish that the omitted token belongs to the discovered field.
export function signatureBinding(bytes: Uint8Array, item: Candidate, count: number): SignatureDecision["pdfBindingReason"] {
  if (count !== 1) return "candidate-count";
  if (item.status !== "extracted") return "extraction";
  if (item.laterUpdates !== 0) return "revision";
  if (bytes.length > maxSectionBytes) return "size-limit";
  let stage: SignatureDecision["pdfBindingReason"] = "revision";
  try {
    const [, start, end, length] = item.byteRange;
    requireValue(end + length === bytes.length);
    stage = "classic-structure";
    const { trailer, objects, streams, signature } = readSection(bytes, 0, bytes.length, start);
    function resolve(value: Value | undefined) {
      const ref = reference(value);
      requireValue(!streams.has(ref));
      return dictionary(objects.get(ref));
    }
    requireValue(!trailer["/Prev"]);
    const root = resolve(trailer["/Root"]);
    requireValue(root["/Type"] === "/Catalog" && !root["/Perms"]);
    stage = "field";
    const form = root["/AcroForm"];
    const acro = typeof form === "string" ? resolve(form) : dictionary(form);
    const fields = acro["/Fields"];
    requireValue(!acro["/XFA"] && Array.isArray(fields) && fields.length === 1);
    const field = resolve(fields[0]);
    requireValue(field["/FT"] === "/Sig" && !field["/Kids"] && !field["/Parent"] && !field["/Lock"]);
    // The merged widget must be reachable exactly once in the same page tree.
    stage = "widget";
    const pages = resolve(root["/Pages"]);
    const kids = pages["/Kids"];
    requireValue(field["/Subtype"] === "/Widget" && pages["/Type"] === "/Pages" &&
      Array.isArray(kids) && pages["/Count"] === String(kids.length) && new Set(kids).size === kids.length);
    let widgets = 0;
    for (const kid of kids) {
      const page = resolve(kid);
      requireValue(page["/Type"] === "/Page" && page["/Parent"] === root["/Pages"]);
      const annotations = page["/Annots"];
      if (!annotations) continue;
      requireValue(Array.isArray(annotations) && annotations.length === 1 && annotations[0] === fields[0]);
      requireValue(!field["/P"] || field["/P"] === kid);
      widgets++;
    }
    requireValue(widgets === 1);
    stage = "signature-dictionary";
    requireValue(signature && resolve(field["/V"]) === signature && signature["/Type"] === "/Sig" &&
      signature["/SubFilter"] === "/" + item.subFilter && !signature["/Reference"]);
    const range = signature["/ByteRange"];
    const contents = signature["/Contents"];
    requireValue(typeof contents === "string" && contents.startsWith("<") && contents.length === end - start);
    requireValue(Array.isArray(range) && range.length === 4 && range.every((n, i) => n === String(item.byteRange[i])));
    function inspect(value: Value): void {
      if (typeof value === "string") return;
      if (Array.isArray(value)) return value.forEach(inspect);
      if (value !== signature) requireValue(!value["/ByteRange"] && value["/Type"] !== "/Sig" && value["/Type"] !== "/DocTimeStamp");
      if (value !== field) requireValue(!value["/FT"] && value["/Subtype"] !== "/Widget" && value["/V"] !== field["/V"]);
      requireValue(value["/Type"] !== "/ObjStm" && value["/Type"] !== "/XRef");
      Object.values(value).forEach(inspect);
    }
    stage = "ambiguous-objects";
    objects.forEach(inspect);
    inspect(trailer);
    return "verified";
  } catch {
    return stage;
  }
}
