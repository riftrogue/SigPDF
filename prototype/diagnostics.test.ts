import { expect, test } from "vitest";
import { verifyPdf } from "@sigpdf/engine";
import { inspectionInput } from "./input";
import { diagnostics } from "./diagnostics";

test("local reports use fixed labels and omit private PDF and certificate fields", async () => {
  const { bytes } = await inspectionInput(undefined, "trusted");
  const result = await verifyPdf(bytes, { password: "synthetic" });
  if (result.status !== "inspected") throw new Error(result.status);
  const signature = result.signatures[0]!;
  const secret = "PRIVATE-TEST-VALUE";
  Object.assign(signature, {
    details: { ...signature.details, subFilter: secret },
    signer: { commonName: secret, serialNumberHex: secret, fingerprintSha256: secret },
    policy: { fieldMDP: { fields: [secret] } },
    trustIssues: [{ code: "unsupported-extension", extensionOid: secret }, { code: secret }],
    timestampEvidence: { claimedTime: secret },
    algorithm: { scheme: secret, hash: secret },
    integrity: secret,
  });
  const text = diagnostics(result);
  expect(text).not.toContain(secret);
  expect(text).not.toMatch(/synthetic|SigPDF test signer|ByteRange|Contents|8710|4096/);
  expect(text).toContain("Format: unknown");
  expect(text).toContain("Integrity: unknown");
  expect(text).toContain("Trust issues: unsupported-extension, unknown");
  expect(text).toContain("Chain: issuer-missing");
  expect(text).toContain("Trust: indeterminate");
  expect(text).toContain("Coverage: current-file");
  expect(text).toContain("Validity: indeterminate");
});

test.each(["password-required", "incorrect-password", "open-failed", "none-detected",
  "discovery-failed", "limit-exceeded"] as const)("only reports the status for %s", status => {
  const result = { status, password: "SECRET", fileName: "PRIVATE", error: "PRIVATE" };
  const note = status === "none-detected" ? "\nDiscovery inconclusive." : "";
  expect(diagnostics(result)).toBe("SigPDF · Local diagnostics\nStatus: " + status + note);
});

test("local CRL statuses stay separate by path position and suppress untrusted strings", async () => {
  const { bytes, trustStore } = await inspectionInput(undefined, "trusted");
  const result = await verifyPdf(bytes, { password: "synthetic", trustStore });
  if (result.status !== "inspected") throw new Error(result.status);
  const s = result.signatures[0]!;
  Object.assign(s, { revocationChecks: [
    { origin: "local", certificateIndex: 0, status: "stale" },
    { origin: "local", certificateIndex: 0, status: "PRIVATE" },
    { origin: "cms", certificateIndex: 0, status: "revoked" },
  ] });
  const report = diagnostics(result, 2);
  expect(report).toContain("Local CRLs supplied: 2");
  expect(report).toContain("Local CRLs for signer: stale, unknown");
  expect(report).not.toMatch(/PRIVATE|revoked/);
});
