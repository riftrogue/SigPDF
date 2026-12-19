import { test, expect } from "vitest";
import { issuers } from "../src/trust/issuers";
import { freshness, progresses } from "../src/revocation/freshness";

const start = new Date("2026-12-09T06:58:47Z");
const end = new Date("2027-01-15T06:58:47Z");
const cca = issuers.find(i => i.id === "cca-india-2022")!;

test("CCA 318 distinguishes clock allowance, missed publication and signed expiry", () => {
  const due = +start + 7 * 86400000;
  expect(freshness(start, end, new Date(due + 300000), cca)).toBe("fresh");
  expect(freshness(start, end, new Date(due + 300001), cca)).toBe("publication-overdue");
  expect(freshness(start, end, new Date("2026-12-19"), cca)).toBe("publication-overdue");
  expect(freshness(start, end, end, cca)).toBe("expired");
  expect(freshness(start, end, new Date(+start - 1), cca)).toBe("future");
  expect(freshness(start, end, new Date(due + 1), { publicationHours: 336, maxAgeHours: 360 })).toBe("fresh");
});

test("sequence comparison handles large numbers, replays and time reversals", () => {
  const list = { number: "9007199254740992", tbsDigest: "a", thisUpdate: start.toISOString(),
    nextUpdate: end.toISOString(), freshness: "fresh" } as const;
  const newer = { ...list, number: "9007199254740993", tbsDigest: "b" };
  expect(progresses(list, list)).toBe(true);
  expect(progresses(list, newer)).toBe(true);
  expect(progresses(newer, list)).toBe(false);
  expect(progresses(list, { ...newer, thisUpdate: "2026-12-08T00:00:00Z" })).toBe(false);
  expect(progresses(list, { ...list, tbsDigest: "b" })).toBe(false);
});
