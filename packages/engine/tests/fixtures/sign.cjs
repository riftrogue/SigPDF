// Fixture generation only. Discard the self-signed key after each run.
const forge = require("node-forge");
const keys = forge.pki.rsa.generateKeyPair(2048);
const cert = forge.pki.createCertificate();
cert.publicKey = keys.publicKey;
cert.serialNumber = "01";
cert.validity.notBefore = new Date("2025-01-01T00:00:00Z");
cert.validity.notAfter = new Date("2035-01-01T00:00:00Z");
const name = [{ name: "commonName", value: "sigPDF synthetic test" }];
cert.setSubject(name);
cert.setIssuer(name);
cert.sign(keys.privateKey, forge.md.sha256.create());
const cms = forge.pkcs7.createSignedData();
cms.content = forge.util.createBuffer(require("node:fs").readFileSync(0));
cms.addCertificate(cert);
cms.addSigner({
  key: keys.privateKey, certificate: cert, digestAlgorithm: forge.pki.oids.sha256,
  authenticatedAttributes: process.argv.includes("--attributes") ? [
    { type: forge.pki.oids.contentType, value: forge.pki.oids.data },
    { type: forge.pki.oids.messageDigest },
  ] : [],
});
cms.sign({ detached: true });
process.stdout.write(Buffer.from(forge.asn1.toDer(cms.toAsn1()).getBytes(), "binary"));
