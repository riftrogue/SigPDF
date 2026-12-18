// Run under Node only. Store public data and the signed sample, never private keys.
import { X509Certificate } from "node:crypto";
import { writeFileSync } from "node:fs";
import { ecKeys, issue, signedSample } from "./chain.ts";

const [rootKey, caKey, leafKey] = await Promise.all([ecKeys(), ecKeys(), ecKeys("P-384")]);
const root = await issue(1, "SigPDF test root", rootKey, "SigPDF test root", rootKey);
const ca = await issue(2, "SigPDF test CA", caKey, "SigPDF test root", rootKey);
const leaf = await issue(3, "SigPDF test signer", leafKey, "SigPDF test CA", caKey, false);
const bytes = await signedSample(leaf, leafKey, [leaf, ca], true);
const certificate = new X509Certificate(new Uint8Array(root.toSchema().toBER(false)));
const data = {
  pdf: bytes.toString("base64"),
  root: certificate.raw.toString("base64"),
  fingerprint: certificate.fingerprint256,
};
writeFileSync(new URL("./trusted.json", import.meta.url), JSON.stringify(data, null, 2) + "\n");
