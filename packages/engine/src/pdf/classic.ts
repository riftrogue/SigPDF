// Restricted PDF subset for comparing small classic revisions.
// Never scan for object names inside strings or silently recover malformed data.
export const maxSectionBytes = 512 * 1024;
export type Value = string | Value[] | Dict;
export type Dict = { [key: string]: Value };
export type Section = {
  objects: Map<string, Dict>;
  streams: Map<string, Uint8Array>;
  trailer: Dict;
  xref: number;
  end: number;
  signature: Dict | undefined;
};

export function requireValue(test: unknown): asserts test {
  if (!test) throw new Error("Unsupported PDF revision");
}

export function dictionary(value: Value | undefined): Dict {
  requireValue(value && typeof value === "object" && !Array.isArray(value));
  return value;
}

export function reference(value: Value | undefined): string {
  requireValue(typeof value === "string" && /^[1-9]\d* 0 R$/.test(value));
  return value;
}

export function readSection(bytes: Uint8Array, begin: number, end: number, gap?: number, allowFollowing = false): Section {
  requireValue(end > begin && end - begin <= maxSectionBytes);
  let text = "";
  for (let i = begin; i < end; i += 8192) {
    text += String.fromCharCode(...bytes.subarray(i, Math.min(i + 8192, end)));
  }
  let pos = 0;
  let tokens = 0;
  let gapOwner: Dict | undefined;
  const whitespace = /[ \r\n\t\f]*/y;
  function take(pattern: RegExp): string {
    pattern.lastIndex = pos;
    const match = pattern.exec(text);
    requireValue(match && match.index === pos);
    pos = pattern.lastIndex;
    return match[0];
  }
  function space() { take(whitespace); }
  function number() { return Number(take(/(?:0|[1-9]\d{0,8})(?!\d)/y)); }
  function value(depth: number): Value {
    requireValue(++tokens <= 8192 && depth <= 12);
    space();
    if (text.startsWith("<<", pos)) {
      pos += 2;
      const dict: Dict = Object.create(null);
      space();
      while (!text.startsWith(">>", pos)) {
        const key = take(/\/[a-zA-Z0-9_.-]+/y);
        requireValue(!(key in dict));
        space();
        if (begin + pos === gap && key === "/Contents") gapOwner = dict;
        dict[key] = value(depth + 1);
        space();
      }
      pos += 2;
      return dict;
    }
    if (text[pos] === "[") {
      pos++;
      const list: Value[] = [];
      space();
      while (text[pos] !== "]") {
        list.push(value(depth + 1));
        space();
      }
      pos++;
      return list;
    }
    return take(/(?:[1-9]\d{0,8} 0 R|\/[a-zA-Z0-9_.-]+|<[0-9a-fA-F]*>|\([ -'*-\[\]-~]*\)|-?\d+(?:\.\d+)?|true|false|null)(?=[ \t\r\n\f/<>\[\]()])/y);
  }

  if (begin === 0) take(/%PDF-\d\.\d[\r\n]+(?:%[\x80-\xff]+[\r\n]+)?/y);
  const objects = new Map<string, Dict>();
  const streams = new Map<string, Uint8Array>();
  const offsets = new Map<number, number>();
  let largest = 0;
  space();
  while (!text.startsWith("xref", pos)) {
    const offset = begin + pos;
    const id = number();
    requireValue(id && !offsets.has(id) && offsets.size < 512);
    largest = Math.max(largest, id);
    take(/ 0 obj\b/y);
    const object = dictionary(value(0));
    objects.set(id + " 0 R", object);
    offsets.set(id, offset);
    space();
    if (text.startsWith("stream", pos)) {
      // Length counts the encoded bytes, including encryption. Never scan or decompress the payload.
      const length = object["/Length"];
      requireValue(typeof length === "string" && /^\d{1,6}$/.test(length));
      requireValue(object["/Type"] !== "/ObjStm" && object["/Type"] !== "/XRef" && !object["/F"]);
      take(/stream\r?\n/y);
      const start = pos;
      pos += Number(length);
      requireValue(pos <= text.length);
      streams.set(id + " 0 R", bytes.subarray(begin + start, begin + pos));
      take(/(?:\r\n?|\n)?endstream\b/y);
      space();
    }
    take(/endobj\b/y);
    space();
  }

  const xref = begin + pos;
  take(/xref[\r\n]+/y);
  let free = false;
  while (!text.startsWith("trailer", pos)) {
    const first = number();
    take(/ +/y);
    const count = number();
    requireValue(count > 0 && count <= 513);
    take(/[ \r\n]+/y);
    for (let id = first; id < first + count; id++) {
      if (!id) {
        requireValue(!free);
        free = true;
        take(/0000000000 65535 f ?[\r\n]+/y);
      } else {
        requireValue(offsets.get(id) === Number(take(/\d{10}/y)));
        offsets.delete(id);
        take(/ 00000 n ?[\r\n]+/y);
      }
    }
  }
  requireValue(!offsets.size);
  take(/trailer\b/y);
  const trailer = dictionary(value(0));
  const size = trailer["/Size"];
  requireValue(typeof size === "string" && /^[1-9]\d{0,8}$/.test(size) && Number(size) > largest);
  requireValue(begin > 0 || (free && Number(size) === objects.size + 1));
  requireValue(!trailer["/XRefStm"]);
  space();
  take(/startxref[ \r\n]+/y);
  requireValue(number() === xref);
  take(/[ \r\n]+%%EOF(?:\r\n?|\n)?/y);
  requireValue(allowFollowing || pos === text.length);
  if (gap !== undefined) requireValue(gapOwner && [...objects.values()].includes(gapOwner));
  return { objects, streams, trailer, xref, end: begin + pos, signature: gapOwner };
}


/** Walk every update in file order so subsequent edits cannot conceal earlier changes. */
export function readUpdates(bytes: Uint8Array, base: Section, count?: number): Section[] {
  requireValue(bytes.length - base.end <= 1024 * 1024);
  const updates: Section[] = [];
  let previous = base;
  while (previous.end < bytes.length) {
    requireValue(updates.length < 8);
    const limit = Math.min(bytes.length, previous.end + 512 * 1024);
    const next = readSection(bytes, previous.end, limit, undefined, true);
    requireValue(next.trailer["/Prev"] === String(previous.xref));
    requireValue(next.trailer["/Root"] === base.trailer["/Root"]);
    requireValue(next.trailer["/Encrypt"] === base.trailer["/Encrypt"]);
    requireValue(Number(next.trailer["/Size"]) >= Number(previous.trailer["/Size"]));
    if (base.trailer["/Encrypt"]) {
      const originalID = base.trailer["/ID"];
      const id = next.trailer["/ID"];
      requireValue(Array.isArray(originalID) && Array.isArray(id) && id[0] && id[0] === originalID[0]);
      requireValue(!next.objects.has(reference(base.trailer["/Encrypt"])));
    }
    updates.push(next);
    previous = next;
  }
  requireValue(count === undefined || count === updates.length);
  return updates;
}
