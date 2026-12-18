import { Integer, Null, ObjectIdentifier, Sequence } from "asn1js";
import { AlgorithmIdentifier, RSASSAPSSParams } from "pkijs";
import { expect, test } from "vitest";
import { signatureAlgorithm } from "../src/crypto/algorithms";

const rsa = new AlgorithmIdentifier({ algorithmId: "1.2.840.113549.1.1.1" });
const sha256 = new AlgorithmIdentifier({ algorithmId: "2.16.840.1.101.3.4.2.1" });
const sha384 = new AlgorithmIdentifier({ algorithmId: "2.16.840.1.101.3.4.2.2" });
const ec = new AlgorithmIdentifier({
  algorithmId: "1.2.840.10045.2.1",
  algorithmParams: new ObjectIdentifier({ value: "1.2.840.10045.3.1.7" }),
});
const placeholder = new Uint8Array();

test("rejects PSS profiles Web Crypto would otherwise interpret differently", () => {
  function pss(mask = sha256, saltLength = 32, trailerField = 1) {
    const params = new RSASSAPSSParams({
      hashAlgorithm: sha256, saltLength, trailerField,
      maskGenAlgorithm: new AlgorithmIdentifier({
        algorithmId: "1.2.840.113549.1.1.8", algorithmParams: mask.toSchema(),
      }),
    });
    return new AlgorithmIdentifier({ algorithmId: "1.2.840.113549.1.1.10", algorithmParams: params.toSchema() });
  }
  expect(signatureAlgorithm(pss(), rsa, placeholder, sha256)?.scheme).toBe("RSA-PSS");
  for (const params of [pss(sha384), pss(sha256, 0), pss(sha256, 32, 2)]) {
    expect(signatureAlgorithm(params, rsa, placeholder, sha256)).toBeUndefined();
  }
  expect(signatureAlgorithm(pss(), rsa, placeholder, sha384)).toBeUndefined();
  expect(signatureAlgorithm(pss(), ec, placeholder, sha256)).toBeUndefined();
  const duplicate = pss();
  const fields = duplicate.algorithmParams.valueBlock.value;
  fields.push(fields[2]);
  expect(signatureAlgorithm(duplicate, rsa, placeholder, sha256)).toBeUndefined();
});

test("checks explicit RSA digest identifiers and rejects generic RSA certificate signatures", () => {
  const alg = new AlgorithmIdentifier({ algorithmId: "1.2.840.113549.1.1.11" });
  expect(signatureAlgorithm(alg, rsa, placeholder, sha384)).toBeUndefined();
  expect(signatureAlgorithm(alg, ec, placeholder, sha256)).toBeUndefined();
  expect(signatureAlgorithm(rsa, rsa, placeholder)).toBeUndefined();
  expect(signatureAlgorithm(rsa, rsa, placeholder, sha384)?.hash).toBe("SHA-384");
});

test("requires ECDSA parameters to be absent and two positive DER integers", () => {
  const alg = new AlgorithmIdentifier({ algorithmId: "1.2.840.10045.4.3.2" });
  const pair = (value: number) => new Uint8Array(new Sequence({
    value: [new Integer({ value }), new Integer({ value: 1 })],
  }).toBER(false));
  expect(signatureAlgorithm(alg, ec, pair(1), sha256)?.scheme).toBe("ECDSA");
  for (const bytes of [pair(-1), pair(0), new Uint8Array([...pair(1), 1])]) {
    expect(signatureAlgorithm(alg, ec, bytes, sha256)).toBeUndefined();
  }
  alg.algorithmParams = new Null();
  expect(signatureAlgorithm(alg, ec, pair(1), sha256)).toBeUndefined();
});
