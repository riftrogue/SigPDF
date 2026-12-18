import type { RevisionAnalysis } from "../types.ts";
import type { Candidate } from "./signatures.ts";

// Inspect only a bounded suffix of the declared span. A footer is evidence
// of a possible revision boundary, never proof of a valid cross-reference graph.
function hasFooter(bytes: Uint8Array, end: number, minimumOffset = 1): boolean {
  const tail = String.fromCharCode(...bytes.subarray(Math.max(0, end - 1024), end));
  const match = /[\r\n]startxref[ \t\r\n]+([0-9]+)[ \t\r\n]+%%EOF(?:\r\n?|\n)?$/.exec(tail);
  if (!match) return false;
  const offset = Number(match[1]);
  if (!Number.isSafeInteger(offset) || offset < minimumOffset || offset >= end - match[0].length) return false;
  const target = String.fromCharCode(...bytes.subarray(offset, Math.min(offset + 64, end)));
  return /^(?:xref\s|\d+\s+\d+\s+obj\b)/.test(target);
}

/** Structural evidence only. Integrity, trust and modification permissions are separate. */
export function analyzeRevision(bytes: Uint8Array, item: Candidate): RevisionAnalysis {
  const unknown = {
    coverage: "indeterminate", modifications: "indeterminate",
    modificationPermission: "indeterminate", laterUpdates: null,
  } as const;
  if (item.status !== "extracted") return unknown;
  const [, , offset, length] = item.byteRange;
  const end = offset + length;
  const laterUpdates = item.laterUpdates;
  if (String.fromCharCode(...bytes.subarray(0, 5)) !== "%PDF-" || !hasFooter(bytes, end)) {
    return { ...unknown, laterUpdates };
  }
  if (end === bytes.length) {
    if (laterUpdates !== 0) return unknown;
    return {
      coverage: "current-file", modifications: "no-later-bytes",
      modificationPermission: "not-applicable", laterUpdates,
    };
  }
  if (laterUpdates !== null && laterUpdates > 0 && hasFooter(bytes, bytes.length, end)) {
    return {
      coverage: "earlier-revision", modifications: "incremental-update",
      modificationPermission: "indeterminate", laterUpdates,
    };
  }
  return { ...unknown, coverage: "partial", modifications: "trailing-data", laterUpdates };
}
