import { expect, test } from "vitest";
import { decideSignature, summarizeDocument } from "../src/verification/decision";

const observed = {
  pdfBindingReason: "verified", evaluatedAt: "2026-12-19T00:00:00Z", trustIssues: [],
  extraction: "extracted", integrity: "passed", trust: "trusted", coverage: "current-file",
  modificationPermission: "not-applicable", revocation: "good", timestamp: "indeterminate",
} as const;

test("all independent conclusive failures survive aggregation", () => {
  const result = decideSignature({
    ...observed, integrity: "failed", trust: "untrusted", revocation: "revoked",
    coverage: "earlier-revision", modificationPermission: "prohibited",
  });
  expect(result).toMatchObject({
    validity: "invalid",
    failures: ["integrity-failed", "certificate-untrusted", "certificate-revoked", "modification-prohibited"],
    unresolved: ["pdf-binding-unconfirmed"], warnings: ["timestamp-indeterminate"],
  });
});

test.each(["failed", "absent", "unchecked", "indeterminate", "unsupported"] as const)(
  "timestamp %s does not establish historical time", timestamp => {
    const decision = decideSignature({ ...observed, timestamp });
    expect(decision).toMatchObject({ validity: "valid", failures: [], unresolved: [], warnings: [`timestamp-${timestamp}`] });
    expect(decideSignature({ ...observed, timestamp }, "historical")).toMatchObject({
      validity: "indeterminate", unresolved: ["historical-time-unestablished"], policyTime: null,
    });
    expect(summarizeDocument([decision])).toEqual({
      validity: "valid", invalidSignatureIndices: [], unresolvedSignatureIndices: [],
    });
  },
);

test("unsupported extraction reports the blocked check once", () => {
  const decision = decideSignature({
    ...observed, extraction: "unsupported", integrity: "unsupported", trust: "indeterminate",
    coverage: "indeterminate", modificationPermission: "indeterminate", revocation: "unknown", timestamp: "unchecked",
  });
  expect(decision.unresolved).toEqual([
    "extraction-unsupported", "trust-indeterminate", "revocation-unknown",
    "coverage-indeterminate", "permission-indeterminate", "pdf-binding-unconfirmed",
  ]);
  expect(decision.validity).toBe("indeterminate");
});

test.each(["unsupported", "indeterminate"] as const)("preserves %s integrity and partial coverage", integrity => {
  expect(decideSignature({
    ...observed, integrity, coverage: "partial", modificationPermission: "indeterminate",
  }).unresolved).toEqual([
    `integrity-${integrity}`, "coverage-partial", "permission-indeterminate", "pdf-binding-unconfirmed",
  ]);
});

test("a permitted later change does not establish full validity", () => {
  expect(decideSignature({
    ...observed, coverage: "earlier-revision", modificationPermission: "permitted",
  })).toMatchObject({ validity: "indeterminate", failures: [], unresolved: ["pdf-binding-unconfirmed"], warnings: ["timestamp-indeterminate"] });
});

test("unsupported profiles and reserved policies cannot obscure a separate failure", () => {
  const unsupported = decideSignature({ ...observed, integrity: "unsupported" });
  const invalid = decideSignature({ ...observed, integrity: "failed" });
  expect(unsupported.validity).toBe("unsupported");
  expect(decideSignature(observed, "long-term").validity).toBe("unsupported");
  expect(summarizeDocument([unsupported, invalid])).toEqual({
    validity: "invalid", invalidSignatureIndices: [1], unresolvedSignatureIndices: [0],
  });
  expect(summarizeDocument([]).validity).toBe("indeterminate");
});

test("replay of incomplete Aadhaar evidence with even a confirmed field stays unresolved", () => {
  expect(decideSignature({ ...observed, timestamp: "absent", revocation: "unknown" })).toMatchObject({
    verificationPolicy: "current-time", policyVersion: "0.0.9", validity: "indeterminate",
    unresolved: ["revocation-unknown"], warnings: ["timestamp-absent"],
  });
});
