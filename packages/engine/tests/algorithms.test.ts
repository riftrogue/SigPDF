import { constants, verify, X509Certificate } from "node:crypto";
import { ContentInfo, SignedData } from "pkijs";
import { fromBER } from "asn1js";
import { expect, test } from "vitest";
import { verifyPdf } from "@sigpdf/engine";
import { ecKeys, issue, keys, signedSample } from "./fixtures/chain";

const profiles = [
  ["RSASSA-PKCS1-v1_5", "SHA-384", ""],
  ["RSASSA-PKCS1-v1_5", "SHA-512", ""],
  ["RSA-PSS", "SHA-256", ""],
  ["RSA-PSS", "SHA-384", ""],
  ["RSA-PSS", "SHA-512", ""],
  ["ECDSA", "SHA-256", "P-256"],
  ["ECDSA", "SHA-384", "P-384"],
  ["ECDSA", "SHA-512", "P-521"],
] as const;

test.each(profiles)("%s %s %s verifies linked certificates and rejects changed content", async (scheme, hash, curve) => {
  const generate = () => curve ? ecKeys(curve) : keys(hash, scheme);
  const [rootKey, leafKey] = await Promise.all([generate(), generate()]);
  const root = await issue(1, "Test root", rootKey, "Test root", rootKey);
  const leaf = await issue(2, "Test signer", leafKey, "Test root", rootKey, false);
  const certificate = new Uint8Array(root.toSchema().toBER(false));
  const x509 = new X509Certificate(certificate);
  const signer = new X509Certificate(new Uint8Array(leaf.toSchema().toBER(false)));
  expect(signer.verify(x509.publicKey)).toBe(true);
  const trustStore = {
    version: "test",
    anchors: [{ id: "test", certificate, fingerprintSha256: x509.fingerprint256 }],
  };
  for (const attrs of [false, true]) {
    const bytes = await signedSample(leaf, leafKey, [leaf], attrs);
    if (!attrs) {
      // Cross-check the detached signature independently of PKI.js verification.
      const start = bytes.indexOf("<", bytes.indexOf("/Contents"));
      const end = bytes.indexOf(">", start) + 1;
      const spans = Buffer.concat([bytes.subarray(0, start), bytes.subarray(end)]);
      const slot = Buffer.from(bytes.toString("ascii", start + 1, end - 1), "hex");
      const info = new ContentInfo({ schema: fromBER(slot).result });
      const cms = new SignedData({ schema: info.content });
      const signature = cms.signerInfos[0]!.signature.valueBlock.valueHexView;
      const key = scheme === "RSA-PSS"
        ? { key: signer.publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST }
        : signer.publicKey;
      expect(verify(hash, spans, key, signature)).toBe(true);
    }
    for (const changed of [false, true]) {
      if (changed) bytes[bytes.indexOf("200 200 ]")] = 51;
      const result = await verifyPdf(bytes, { password: "synthetic", trustStore });
      if (result.status !== "inspected") throw new Error(result.status);
      expect(result.signatures[0]).toMatchObject({
        algorithm: { scheme, hash },
        integrity: changed ? "failed" : "passed",
        trust: "trusted", validity: changed ? "invalid" : "indeterminate",
        signer: { publicKey: curve ? { algorithm: "EC", curve } : { algorithm: "RSA" } },
      });
    }
  }
}, 30000);
