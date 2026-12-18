import { expect, test } from "vitest";
import { decideSignature, summarizeDocument } from "../src/verification/decision";

const observed = {
  extraction: "extracted", integrity: "passed", trust: "trusted", coverage: "current-file",
  modificationPermission: "not-applicable", revocation: "good", timestamp: "indeterminate",
} as const;

test("all independent conclusive failures survive aggregation", () => {
  const result = decideSignature({
    ...observed, integrity: "failed", trust: "untrusted", revocation: "revoked",
    coverage: "earlier-revision", modificationPermission: "prohibited",
  });
  expect(result).toEqual({
    validity: "invalid",
    failures: ["integrity-failed", "certificate-untrusted", "certificate-revoked", "modification-prohibited"],
    unresolved: ["timestamp-indeterminate"],
  });
});

test.each(["failed", "absent", "unchecked", "indeterminate", "unsupported"] as const)(
  "timestamp %s leaves the outer signature unresolved", timestamp => {
    const decision = decideSignature({ ...observed, timestamp });
    expect(decision).toEqual({ validity: "indeterminate", failures: [], unresolved: [`timestamp-${timestamp}`] });
    expect(summarizeDocument([decision])).toEqual({
      validity: "indeterminate", invalidSignatureIndices: [], unresolvedSignatureIndices: [0],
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
    "coverage-indeterminate", "permission-indeterminate", "timestamp-unchecked",
  ]);
  expect(decision.validity).toBe("indeterminate");
});

test.each(["unsupported", "indeterminate"] as const)("preserves %s integrity and partial coverage", integrity => {
  expect(decideSignature({
    ...observed, integrity, coverage: "partial", modificationPermission: "indeterminate",
  }).unresolved).toEqual([
    `integrity-${integrity}`, "coverage-partial", "permission-indeterminate", "timestamp-indeterminate",
  ]);
});

test("a permitted later change does not establish full validity", () => {
  expect(decideSignature({
    ...observed, coverage: "earlier-revision", modificationPermission: "permitted",
  })).toEqual({ validity: "indeterminate", failures: [], unresolved: ["timestamp-indeterminate"] });
});
