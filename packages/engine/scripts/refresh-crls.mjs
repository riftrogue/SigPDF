// Explicit maintenance only. No document, user-supplied URL or verification request.
import { X509Certificate } from "node:crypto";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { fromDER } from "asn1js";
import { Certificate, CertificateRevocationList } from "pkijs";

const directory = new URL("../../../resources/trust-store/", import.meta.url);
const [root] = JSON.parse(readFileSync(new URL("manifest.json", directory))).anchors;
const repository = "https://www.certificate.digital/";
const sources = [
  {
    id: "cca-india-2022", pin: root.fingerprintSha256,
    crl: "https://cca.gov.in/rw/resources/CCAIndia2022Latest.crl",
  },
  {
    id: "capricorn-ca-2022", parent: "cca-india-2022",
    pin: "E3:02:C8:E2:48:1E:9F:12:67:B0:6E:92:74:25:39:C6:C3:6B:A9:DB:C4:CB:8C:31:5C:8D:58:20:B7:24:91:B2",
    cert: repository + "repository/CapricornCA2022.cer",
    crl: repository + "crl/CapricornCA2022.crl",
  },
  {
    id: "capricorn-document-signer-2022", parent: "capricorn-ca-2022",
    pin: "7C:1C:A6:9F:26:05:44:12:14:8E:F3:81:F4:5B:B9:19:69:8D:55:AF:FC:43:57:83:CD:66:22:BD:7E:A3:4F:00",
    cert: repository + "repository/CapricornSubCAforDocumentSignerDSC2022.cer",
    crl: repository + "crl/CapricornSubCAforDocumentSignerDSC2022.crl",
  },
  {
    id: "signx-ca-2022", parent: "cca-india-2022", base64: true,
    pin: "A8:D6:36:3A:FE:B8:FE:0F:C8:B6:27:02:29:54:D5:68:18:72:EA:4D:99:8E:59:B3:D8:39:5A:BC:C3:95:34:52",
    cert: "https://signxca.com/repository/aia/SignXRootCA2022.cer",
    crl: "https://signxca.com/repository/crl/SignXRootCA2022.crl",
  },
];

async function download(url) {
  const response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error(url + " returned " + response.status);
  const parts = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > 256 * 1024) throw new Error("Oversized public data");
    parts.push(chunk);
  }
  return Buffer.concat(parts);
}

function decode(bytes) {
  const { offset, result } = fromDER(bytes, { maxDepth: 24, maxNodes: 4096 });
  if (offset !== bytes.length) throw new Error("Unsupported DER");
  return result;
}

const certificates = new Map();
const lists = [];
for (const source of sources) {
  const data = source.cert ? await download(source.cert) :
    readFileSync(new URL("cca-india-2022.pem", directory));
  const cert = new X509Certificate(source.base64 ? Buffer.from(data.toString("ascii"), "base64") : data);
  const signer = source.parent ? certificates.get(source.parent) : cert;
  if (!cert.ca || cert.fingerprint256 !== source.pin || !cert.checkIssued(signer) || !cert.verify(signer.publicKey)) {
    throw new Error("Unexpected issuing certificate for " + source.id);
  }
  const issuer = new Certificate({ schema: decode(cert.raw) });
  const bytes = await download(source.crl);
  const list = new CertificateRevocationList({ schema: decode(bytes) });
  if (!list.issuer.isEqual(issuer.subject.valueBeforeDecode) || !await list.verify({ issuerCertificate: issuer })) {
    throw new Error("CRL signature check failed for " + source.id);
  }
  const start = list.thisUpdate.value;
  const end = list.nextUpdate?.value;
  if (!end || !(start <= new Date() && new Date() < end)) throw new Error("Outside issuer interval for " + source.id);
  // Preserve the signed list even when the engine's shorter freshness cap makes it stale.
  console.log(source.id, start.toISOString(), end.toISOString(),
    Date.now() - start.getTime() > 7 * 86400000 ? "stale under local policy" : "within age limit");
  lists.push(bytes.toString("base64"));
  certificates.set(source.id, cert);
}
const temp = new URL("local-crls.json." + process.pid + ".tmp", directory);
writeFileSync(temp, JSON.stringify(lists), { flag: "wx" });
renameSync(temp, new URL("local-crls.json", directory));
