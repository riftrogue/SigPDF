import { createHash, X509Certificate } from "node:crypto";
import { beforeAll, expect, test, vi } from "vitest";
import { verifyPdf, type TrustStore } from "@sigpdf/engine";
import { loadTrustStore } from "../src/trust/store";
import { issue, keys, signedSample } from "./fixtures/chain";

function pin(certificate: Uint8Array, id = "test-root") {
  const hash = createHash("sha256").update(certificate).digest("hex");
  return { id, certificate, fingerprintSha256: hash.match(/../g)!.join(":").toUpperCase() };
}

let root: Uint8Array, wrongRoot: Uint8Array, nonCA: Uint8Array;
let partial: Uint8Array, embedded: Uint8Array;

beforeAll(async () => {
  const [a, b, c] = await Promise.all([keys(), keys(), keys()]);
  const ca = await issue(1, "Root", a, "Root", a);
  const middle = await issue(2, "Intermediate", b, "Root", a);
  const leaf = await issue(3, "Signer", c, "Intermediate", b, false);
  const other = await issue(4, "Root", b, "Root", b);
  const end = await issue(5, "End", c, "End", c, false);
  root = new Uint8Array(ca.toSchema().toBER(false));
  wrongRoot = new Uint8Array(other.toSchema().toBER(false));
  nonCA = new Uint8Array(end.toSchema().toBER(false));
  partial = await signedSample(leaf, c, [middle, leaf]);
  embedded = await signedSample(leaf, c, [middle, ca, leaf]);
}, 30000);

async function inspect(bytes: Uint8Array, store?: TrustStore | null) {
  const options = store === undefined ? {} : { trustStore: store };
  const result = await verifyPdf(bytes, { password: "synthetic", ...options });
  if (result.status !== "inspected") throw new Error(result.status);
  return result.signatures[0]!;
}

test("the default bundle contains only the pinned CCA India 2022 document root", async () => {
  const local = await loadTrustStore();
  expect(local.info).toEqual({ status: "loaded", version: "india-1" });
  expect(local.anchors).toHaveLength(1);
  const cert = new X509Certificate(local.anchors[0]!.bytes);
  expect(cert.subject).toContain("CN=CCA India 2022");
  expect(cert.ca).toBe(true);
  expect(cert.verify(cert.publicKey)).toBe(true);
  expect(cert.fingerprint256).toBe("9A:3F:D3:17:67:98:E8:42:DD:CB:12:C2:62:F1:1C:FA:CC:A7:0A:8B:84:C6:EA:6F:DA:30:84:2A:95:A9:4C:D8");
  const result = await inspect(embedded);
  expect(result.trustStore).toEqual(local.info);
  expect(result.chain.status).toBe("self-signed-end");
  expect(result.chain.anchor).toBeUndefined();
});

test("finds an exact anchor with or without the embedded root, offline", async () => {
  const anchor = pin(root);
  const fetch = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("offline"));
  try {
    for (const pdf of [partial, embedded]) {
      const result = await inspect(pdf, { version: "test", anchors: [anchor] });
      expect(result).toMatchObject({
        trustStore: { status: "loaded", version: "test" },
        integrity: "passed", trust: "trusted", validity: "indeterminate",
        trustIssues: [], revocation: "unknown", timestamp: "unchecked",
        chain: { status: "anchor-found", anchor: { id: anchor.id, fingerprintSha256: anchor.fingerprintSha256 } },
      });
      expect(result.chain.certificates.map(c => c.commonName)).toEqual(["Signer", "Intermediate", "Root"]);
    }
    expect(fetch).not.toHaveBeenCalled();
  } finally {
    fetch.mockRestore();
  }
});

test("a matching name with a different key cannot authorize an embedded root", async () => {
  const result = await inspect(embedded, { version: "wrong", anchors: [pin(wrongRoot)] });
  expect(result.chain.status).toBe("self-signed-end");
  expect(result.chain.anchor).toBeUndefined();
  expect(result.trust).toBe("untrusted");
});

test("rejects a whole malformed store without dropping the signed-byte result", async () => {
  const altered = root.slice();
  altered[altered.length - 1] ^= 1;
  const valid = pin(root);
  for (const anchors of [
    [valid, { ...pin(wrongRoot, "other"), fingerprintSha256: "wrong" }],
    [pin(altered)], [pin(nonCA)], [pin(new Uint8Array([1, 2]))],
    [valid, pin(wrongRoot)], [valid, pin(root, "duplicate")], [],
  ]) {
    const result = await inspect(partial, { version: "invalid", anchors });
    expect(result).toMatchObject({
      integrity: "passed", validity: "indeterminate", trust: "indeterminate",
      trustStore: { status: "unavailable" }, chain: { status: "issuer-missing" },
    });
  }
});

test("a disabled store uses only embedded certificates", async () => {
  const result = await inspect(partial, null);
  expect(result.trustStore.status).toBe("disabled");
  expect(result.trust).toBe("indeterminate");
  expect(result.trustIssues).toEqual([{ code: "store-disabled" }]);
  expect(result.chain.status).toBe("issuer-missing");
});

test("snapshots the store and keeps a tampered document invalid even with an anchor", async () => {
  const bytes = new Uint8Array(partial);
  bytes[bytes.length - 1] = 32;
  const anchor = pin(root.slice());
  const pending = inspect(bytes, { version: "test", anchors: [anchor] });
  anchor.certificate.fill(0);
  expect(await pending).toMatchObject({
    chain: { status: "anchor-found" }, integrity: "failed", trust: "trusted", validity: "invalid",
  });
});
