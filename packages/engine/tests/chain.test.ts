import { X509Certificate } from "node:crypto";
import { beforeAll, expect, test } from "vitest";
import { Certificate } from "pkijs";
import { verifyPdf } from "@sigpdf/engine";
import { buildChain } from "../src/certificates/chain";
import { inspectCertificate } from "../src/certificates/inspect";
import { issue, keys, signedSample } from "./fixtures/chain";
import { sampleBytes } from "./fixtures/sample";

let rootKey: CryptoKeyPair, caKey: CryptoKeyPair, leafKey: CryptoKeyPair;
let root: Certificate, ca: Certificate, leaf: Certificate;
beforeAll(async () => {
  [rootKey, caKey, leafKey] = await Promise.all([keys(), keys(), keys()]);
  root = await issue(1, "Root", rootKey, "Root", rootKey);
  ca = await issue(2, "Intermediate", caKey, "Root", rootKey);
  leaf = await issue(3, "Signer", leafKey, "Intermediate", caKey, false);
}, 30000);

async function inspect(pdf: Uint8Array) {
  const result = await verifyPdf(pdf, { password: "synthetic" });
  if (result.status !== "inspected") throw new Error(result.status);
  const untrusted = result.signatures[0]!.chain.status === "self-signed-end";
  expect(result.signatures[0]).toMatchObject({
    integrity: "passed", trust: untrusted ? "untrusted" : "indeterminate",
    validity: untrusted ? "invalid" : "indeterminate",
  });
  return result.signatures[0]!.chain;
}

test("builds a signer-first path from shuffled CMS certificates, ignoring a wrong key", async () => {
  const decoy = await issue(4, "Intermediate", rootKey, "Root", rootKey);
  const chain = await inspect(await signedSample(leaf, leafKey, [root, decoy, leaf, ca]));
  expect(chain.status).toBe("self-signed-end");
  expect(chain.certificates.map(c => c.commonName)).toEqual(["Signer", "Intermediate", "Root"]);
  const path = chain.certificates.map(c => new X509Certificate(c.certificate));
  expect(path[0]!.verify(path[1]!.publicKey)).toBe(true);
  expect(path[1]!.verify(path[2]!.publicKey)).toBe(true);
  expect(path[2]!.verify(path[2]!.publicKey)).toBe(true);
});

test("a self-signed signer remains untrusted", async () => {
  const chain = await inspect(sampleBytes(false));
  expect(chain.status).toBe("self-signed-end");
  expect(chain.certificates).toHaveLength(1);
});

test("retains a partial chain when the root is absent", async () => {
  const chain = await inspect(await signedSample(leaf, leafKey, [ca, leaf]));
  expect(chain.status).toBe("issuer-missing");
  expect(chain.certificates).toHaveLength(2);
});

test("rejects a same-name issuer with the wrong key", async () => {
  const decoy = await issue(5, "Intermediate", rootKey, "Root", rootKey);
  const chain = await inspect(await signedSample(leaf, leafKey, [leaf, decoy]));
  expect(chain.status).toBe("signature-mismatch");
  expect(chain.certificates).toHaveLength(1);
});

test("does not choose arbitrarily between matching cross-certificates", async () => {
  const other = await issue(6, "Intermediate", caKey, "Other", rootKey);
  const chain = await inspect(await signedSample(leaf, leafKey, [leaf, other, ca]));
  expect(chain.status).toBe("ambiguous");
  expect(chain.certificates).toHaveLength(1);
});

test("stops issuer cycles without repeating certificates", async () => {
  const cyclic = await issue(7, "Root", rootKey, "Intermediate", caKey);
  const chain = await inspect(await signedSample(leaf, leafKey, [leaf, ca, cyclic]));
  expect(chain.status).toBe("cycle");
  expect(chain.certificates).toHaveLength(3);
});

test("caps candidate count before traversal", async () => {
  const bytes = new Uint8Array(leaf.toSchema().toBER(false));
  const entry = { cert: Certificate.fromBER(bytes), bytes };
  const signer = await inspectCertificate(entry.cert, bytes);
  const path = await buildChain(entry, signer, Array(17).fill(entry));
  expect(path.status).toBe("limit-exceeded");
  expect(path.certificates).toHaveLength(1);
});

test("matching issuer and subject names alone do not establish a self-signature", async () => {
  const wrongSignature = await issue(8, "Root", rootKey, "Root", leafKey);
  const chain = await inspect(await signedSample(leaf, leafKey, [leaf, ca, wrongSignature]));
  expect(chain.status).toBe("signature-mismatch");
  expect(chain.certificates).toHaveLength(3);
});

test("a SHA-384 issuer can certify a SHA-256 signer", async () => {
  const key384 = await keys("SHA-384");
  const issuer = await issue(9, "Root", key384, "Root", key384);
  const other = await issue(10, "Intermediate", caKey, "Root", key384);
  expect(other.signatureAlgorithm.algorithmId).toBe("1.2.840.113549.1.1.12");
  const chain = await inspect(await signedSample(leaf, leafKey, [leaf, issuer, other]));
  expect(chain.status).toBe("self-signed-end");
  expect(chain.certificates).toHaveLength(3);
});

test("unsupported SHA-1 certificate links leave CMS integrity intact", async () => {
  const legacy = await keys("SHA-1");
  const issuer = await issue(11, "Root", legacy, "Root", legacy);
  const other = await issue(12, "Intermediate", caKey, "Root", legacy);
  const chain = await inspect(await signedSample(leaf, leafKey, [leaf, issuer, other]));
  expect(chain.status).toBe("unsupported");
  expect(chain.certificates).toHaveLength(2);
});

test("duplicate issuer bytes do not create an ambiguous branch", async () => {
  const chain = await inspect(await signedSample(leaf, leafKey, [leaf, ca, ca, root]));
  expect(chain.status).toBe("self-signed-end");
  expect(chain.certificates).toHaveLength(3);
});
