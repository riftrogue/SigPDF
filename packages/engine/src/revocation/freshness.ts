import type { RevocationCheck } from "../types.ts";

export type Schedule = { maxAgeHours: number; publicationHours?: number };
export type ListInfo = NonNullable<RevocationCheck["crl"]>;
export type Observation = { crl?: ListInfo };

// Local clock allowance applies to expected publication only. Never extend
// nextUpdate or use a list before its signed issuance time.
export function freshness(start: Date, end: Date | undefined, now: Date,
  rule: Schedule | number = 168): ListInfo["freshness"] {
  const age = +now - +start;
  if (!end || !(start < end) || !Number.isFinite(age)) return "invalid-window";
  if (age < 0) return "future";
  if (now >= end) return "expired";
  const { maxAgeHours, publicationHours } = typeof rule === "number" ? { maxAgeHours: rule } : rule;
  if (age > maxAgeHours * 3600000) return "age-limit";
  if (publicationHours && age > publicationHours * 3600000 + 300000) return "publication-overdue";
  return "fresh";
}

// Only compare authenticated direct, complete lists for the same issuer.
// RFC 5280 §5.2.3 allows gaps. Equal numbers must identify identical TBS.
export function progresses(previous: ListInfo, next: ListInfo) {
  return previous.number === next.number ? previous.tbsDigest === next.tbsDigest :
    BigInt(next.number) > BigInt(previous.number) && next.thisUpdate >= previous.thisUpdate;
}

export function consistent(checks: RevocationCheck[]) {
  const lists = checks.flatMap(c => c.crl && c.crl.freshness !== "future" ? [c.crl] : [])
    .sort((a, b) => Number(BigInt(a.number) - BigInt(b.number)));
  return lists.every((list, i) => !i || progresses(lists[i - 1]!, list)) &&
    (!lists.some(l => l.freshness === "fresh") || lists.at(-1)?.freshness === "fresh");
}
