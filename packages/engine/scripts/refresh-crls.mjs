// Explicit maintenance only. No document, user-supplied URL or verification request.
import { get } from "node:https";
import { rootCertificates } from "node:tls";
import { X509Certificate } from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { fromDER } from "asn1js";
import { Certificate } from "pkijs";

import { issuers } from "../src/trust/issuers.ts";
import { authenticateCrl } from "../src/revocation/issuer.ts";
import { progresses } from "../src/revocation/freshness.ts";
import { parseDirectCrl, scanEntries } from "../src/revocation/archive.ts";

const directory = new URL("../../../resources/trust-store/", import.meta.url);
const [root] = JSON.parse(readFileSync(new URL("manifest.json", directory))).anchors;
const repository = "https://www.certificate.digital/";
const sources = [
  {
    id: "cca-india-2022",
    crl: "https://cca.gov.in/rw/resources/CCAIndia2022Latest.crl",
  },
  {
    id: "capricorn-ca-2022", parent: "cca-india-2022",
    cert: repository + "repository/CapricornCA2022.cer",
    crl: repository + "crl/CapricornCA2022.crl",
  },
  {
    id: "capricorn-document-signer-2022", parent: "capricorn-ca-2022",
    cert: repository + "repository/CapricornSubCAforDocumentSignerDSC2022.cer",
    crl: repository + "crl/CapricornSubCAforDocumentSignerDSC2022.crl",
  },
  {
    id: "signx-ca-2022", parent: "cca-india-2022", base64: true,
    cert: "https://signxca.com/repository/aia/SignXRootCA2022.cer",
    crl: "https://signxca.com/repository/crl/SignXRootCA2022.crl",
  },
  {
    id: "signx-organization-2022", parent: "signx-ca-2022", base64: true,
    cert: "https://signxca.com/repository/aia/SignXClass3Organization.cer",
    crl: "https://signxca.com/repository/crl/SignXClass3Organization.crl",
  },
  {
    id: "ncode-ca-2022", parent: "cca-india-2022", pem: "ncodeca22.pem",
    crl: "https://www.ncodesolutions.com/repository/ncodeca22.crl",
  },
  {
    id: "ncode-dsc-2022", parent: "ncode-ca-2022", pem: "ncodeca22Subca1.pem",
    crl: "https://www.ncodesolutions.com/repository/ncodeca22subca1.crl",
  },
];

async function download(url) {
  // The public (n)Code host omits its TLS intermediate on some connections.
  // Supply the missing link only for that host. Require a Node-trusted root.
  const options = { signal: AbortSignal.timeout(15000) };
  if (new URL(url).hostname === "www.ncodesolutions.com") {
    const bridge = new X509Certificate(readFileSync(new URL("sectigo-ov-r36.pem", directory)));
    const parent = rootCertificates.map(pem => new X509Certificate(pem))
      .find(root => bridge.checkIssued(root) && bridge.verify(root.publicKey));
    if (!parent || !bridge.ca || bridge.fingerprint256 !==
        "65:42:D1:76:BE:D5:0F:19:3C:0C:E2:97:AE:44:EC:D8:A0:A8:6B:EC:2E:DE:68:27:69:34:40:59:B4:E7:85:30") {
      throw new Error("Unverified TLS intermediate");
    }
    options.ca = [parent.toString(), bridge.toString()];
    options.allowPartialTrustChain = false;
  }
  const response = await new Promise((resolve, reject) => get(url, options, resolve).on("error", reject));
  if (response.statusCode !== 200) {
    response.destroy();
    throw new Error(url + " returned " + response.statusCode);
  }
  const parts = [];
  let size = 0;
  for await (const chunk of response) {
    size += chunk.length;
    if (size > 512 * 1024) throw new Error("Oversized public data");
    parts.push(chunk);
  }
  return Buffer.concat(parts);
}

function decode(bytes) {
  const { offset, result } = fromDER(bytes, { maxDepth: 24, maxNodes: 4096 });
  if (offset !== bytes.length) throw new Error("Unsupported DER");
  return result;
}

const snapshot = new URL("local-crls.json", directory);
const saved = existsSync(snapshot) ? JSON.parse(readFileSync(snapshot, "utf8")) : [];
const now = new Date();
async function inspect(bytes, issuer, profile) {
  const parsed = parseDirectCrl(bytes);
  const info = {};
  if (!parsed) throw new Error("Malformed list");
  await authenticateCrl(parsed.crl, issuer, now, profile, info);
  const { list, crl } = parsed;
  if (list && list.body === list.end) console.warn(profile.id, "empty sequence remains unsupported for status");
  if (!info.crl || (list && list.body !== list.end && scanEntries(bytes.subarray(list.body, list.end), undefined,
      crl.thisUpdate.value, 16384) !== "good")) throw new Error("Unsupported or unverified list for " + profile.id);
  return info.crl;
}

const certificates = new Map();
const lists = [];
for (const source of sources) {
  const profile = issuers.find(item => item.id === source.id);
  const data = source.cert ? await download(source.cert) :
    readFileSync(new URL(source.pem ?? "cca-india-2022.pem", directory));
  const cert = new X509Certificate(source.base64 ? Buffer.from(data.toString("ascii"), "base64") : data);
  const signer = source.parent ? certificates.get(source.parent) : cert;
  if (!cert.ca || cert.fingerprint256 !== profile.pin || (!source.parent && root.fingerprintSha256 !== profile.pin) || !cert.checkIssued(signer) || !cert.verify(signer.publicKey)) {
    throw new Error("Unexpected issuing certificate for " + source.id);
  }
  const issuer = new Certificate({ schema: decode(cert.raw) });
  const bytes = await download(source.crl);
  const next = await inspect(bytes, issuer, profile);
  if (["invalid-window", "future", "expired"].includes(next.freshness)) throw new Error("Outside issuer interval for " + source.id);
  const prior = saved[lists.length];
  if (prior !== undefined && !progresses(await inspect(Buffer.from(prior, "base64"), issuer, profile), next)) {
    throw new Error("Rollback or inconsistent CRL number for " + source.id);
  }
  console.log(source.id, next.number, next.thisUpdate, next.nextUpdate, next.freshness);
  lists.push(bytes.toString("base64"));
  certificates.set(source.id, cert);
}
if (lists.reduce((total, item) => total + Buffer.byteLength(item, "base64"), 0) > 1048576) throw new Error("CRL set too large");
const temp = new URL("local-crls.json." + process.pid + ".tmp", directory);
writeFileSync(temp, JSON.stringify(lists), { flag: "wx" });
renameSync(temp, new URL("local-crls.json", directory));
