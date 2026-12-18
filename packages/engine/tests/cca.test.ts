import { X509Certificate } from "node:crypto";
import { Extension, ExtKeyUsage } from "pkijs";
import { beforeAll, expect, test, vi } from "vitest";
import { verifyPdf, type TrustStore } from "@sigpdf/engine";
import { ecKeys, issue, signedSample } from "./fixtures/chain";

// Substitute only the test module's bundled root. No public issuer's private key is needed.
const pins = vi.hoisted(() => [] as TrustStore["anchors"][number][]);
vi.mock("../src/trust/bundled.ts", () => ({ bundled: { version: "synthetic", anchors: pins } }));

const adobe = "1.2.840.113583.1.1.5";
const microsoft = "1.3.6.1.4.1.311.10.3.12";
const email = "1.3.6.1.5.5.7.3.4";
const client = "1.3.6.1.5.5.7.3.2";
let rootKey: CryptoKeyPair;

async function anchor(key: CryptoKeyPair) {
  const root = await issue(1, "Synthetic CCA", key, "Synthetic CCA", key);
  const certificate = new Uint8Array(root.toSchema().toBER(false));
  return { id: "cca-india-2022", certificate, fingerprintSha256: new X509Certificate(certificate).fingerprint256 };
}

beforeAll(async () => {
  rootKey = await ecKeys();
  pins.push(await anchor(rootKey));
});

async function inspect(purposes: string[], option = "") {
  const key = option === "lookalike" ? await ecKeys() : rootKey;
  const caKey = await ecKeys();
  const subKey = await ecKeys();
  const signer = await ecKeys();
  const ca = await issue(2, "CA", caKey, "Synthetic CCA", key);
  const sub = await issue(3, "Sub CA", subKey, "CA", caKey);
  const leaf = await issue(4, "Test signer", signer, "Sub CA", subKey, false);
  const target = option === "issuer" ? sub : leaf;
  target.extensions!.push(new Extension({
    extnID: "2.5.29.37", critical: option === "critical",
    extnValue: new ExtKeyUsage({ keyPurposes: purposes }).toSchema().toBER(false),
  }));
  await target.sign(target === leaf ? subKey.privateKey : caKey.privateKey, "SHA-256");
  const pdf = await signedSample(leaf, signer, [sub, leaf, ca], true);
  const result = await verifyPdf(pdf, {
    password: "synthetic",
    ...(option === "lookalike" && { trustStore: { version: "synthetic", anchors: [await anchor(key)] } }),
  });
  if (result.status !== "inspected") throw new Error(result.status);
  const signature = result.signatures[0]!;
  expect(signature.integrity).toBe("passed");
  expect(signature.chain.status).toBe("anchor-found");
  expect(signature.chain.certificates).toHaveLength(4);
  return signature;
}

test.each([[adobe], [microsoft], [client, email, adobe, microsoft, "1.3.6.1.4.1.311.20.2.2"]])(
  "accepts a CCA document signing purpose including %s", async (...oids) => {
    expect(await inspect(oids)).toMatchObject({ trust: "trusted", validity: "indeterminate", trustIssues: [] });
  },
);

test.each(["issuer", "critical", "lookalike", "unrelated"])("restricts CCA compatibility for %s", async option => {
  const result = await inspect(option === "unrelated" ? [email, client] : [adobe], option);
  expect(result.trust).toBe("untrusted");
  expect(result.trustIssues).toMatchObject([{ code: "extended-key-usage", certificateIndex: option === "issuer" ? 1 : 0 }]);
});
