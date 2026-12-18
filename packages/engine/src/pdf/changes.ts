import type { RevisionChange } from "../types.ts";
import { dictionary, reference, requireValue, type Dict, type Section, type Value } from "./classic.ts";

export function changedKeys(before: Dict, after: Dict) {
  return [...new Set([...Object.keys(before), ...Object.keys(after)])]
    .filter(key => JSON.stringify(before[key]) !== JSON.stringify(after[key]));
}

// Resolve the page tree from the signed snapshot only. Never follow redefined objects here.
function pageObjects(base: Section, catalog: Dict) {
  const pages = new Map<string, Value | undefined>();
  const contents = new Set<string>();
  const visited = new Set<string>();
  function visit(value: Value | undefined, depth: number, rotation?: Value) {
    const id = reference(value);
    requireValue(depth <= 12 && !visited.has(id) && !base.streams.has(id));
    visited.add(id);
    const obj = dictionary(base.objects.get(id));
    if (obj["/Type"] === "/Page") {
      pages.set(id, rotation);
      const refs = obj["/Contents"];
      if (refs) for (const ref of Array.isArray(refs) ? refs : [refs]) contents.add(reference(ref));
      return;
    }
    const kids = obj["/Kids"];
    requireValue(obj["/Type"] === "/Pages" && Array.isArray(kids));
    for (const child of kids) visit(child, depth + 1, obj["/Rotate"] ?? rotation);
  }
  visit(catalog["/Pages"], 0);
  return { pages, contents };
}

function geometryChanged(before: Dict, after: Dict, inherited?: Value) {
  function rotation(value: Value | undefined) {
    const raw = value ?? inherited ?? "0";
    if (typeof raw !== "string" || !/^-?\d{1,9}$/.test(raw) || Number(raw) % 90) return;
    return ((Number(raw) % 360) + 360) % 360;
  }
  const a = rotation(before["/Rotate"]);
  const b = rotation(after["/Rotate"]);
  if (a !== undefined && b !== undefined && a !== b) return true;
  for (const key of ["/MediaBox", "/CropBox"]) {
    const left = before[key];
    const right = after[key];
    const coordinate = (v: Value) => typeof v === "string" && /^-?\d{1,9}(?:\.\d{1,9})?$/.test(v);
    if (Array.isArray(left) && Array.isArray(right) && left.length === 4 && right.length === 4 &&
        left.every(coordinate) && right.every(coordinate) &&
        left.some((v, i) => Number(v) !== Number(right[i]))) return true;
  }
  return false;
}

function streamChanged(before?: Uint8Array, after?: Uint8Array) {
  if (!before || !after) return before !== after;
  return before.length !== after.length || !before.every((byte, i) => byte === after[i]);
}

export type Edit = RevisionChange & { keys: string[]; before?: Dict; after: Dict };

export function compareUpdates(base: Section, catalog: Dict, updates: Section[]): Edit[] {
  const { pages, contents } = pageObjects(base, catalog);
  const objects = new Map(base.objects);
  const streams = new Map(base.streams);
  const edits: Edit[] = [];
  for (const [index, section] of updates.entries()) {
    for (const [id, after] of section.objects) {
      const before = objects.get(id);
      const stream = section.streams.get(id);
      const changed = streamChanged(streams.get(id), stream);
      const keys = before ? changedKeys(before, after) : Object.keys(after);
      objects.set(id, after);
      if (stream) streams.set(id, stream);
      else streams.delete(id);
      if (before && !changed && !keys.length) continue;
      let kind: Edit["kind"] = "other";
      if (contents.has(id) || (pages.has(id) && keys.includes("/Contents"))) kind = "page-content";
      else if (before && pages.has(id) && geometryChanged(before, after, pages.get(id))) {
        kind = "page-geometry";
      } else if (changed || stream) kind = "stream";
      else if (!base.trailer["/Encrypt"] && before?.["/FT"] === "/Tx" && keys.includes("/V")) kind = "field-value";
      edits.push({ update: index + 1, objectRef: id, kind, keys, ...(before && { before }), after });
    }
  }
  return edits;
}
