export type NameAttribute = { oid: string; value: string | null };

/** Untrusted X.509 metadata. Dates are UTC strings, without a validity decision. */
export type CertificateDetails = {
  certificate: Uint8Array;
  commonName: string | null;
  subject: NameAttribute[];
  issuer: NameAttribute[];
  serialNumberHex: string;
  notBefore: string;
  notAfter: string;
  publicKey:
    | { oid: string; algorithm: "RSA"; modulusBits: number | null; exponentHex: string }
    | { oid: string; algorithm: "unsupported" };
  fingerprintSha256: string | null;
};

export type SignerCertificate = CertificateDetails;

/** Candidate path in signer-first order. No certificate is a trust anchor here. */
export type CertificateChain = {
  status: "not-built" | "self-signed-end" | "issuer-missing" | "signature-mismatch"
    | "ambiguous" | "cycle" | "unsupported" | "indeterminate" | "limit-exceeded";
  certificates: CertificateDetails[];
};

export type IntegrityResult = {
  chain: CertificateChain;
  integrity: "passed" | "failed" | "unsupported" | "indeterminate";
  trust: "unchecked";
  signer?: SignerCertificate;
};

export type VerifyOptions = { password?: string };

export type SignatureResult = IntegrityResult & {
  validity: "invalid" | "indeterminate";
  modifications: "unchecked";
  extraction: "unsupported" | "extracted";
  details?: {
    byteRange: [0, number, number, number];
    subFilter: string | null;
    contentsLength: number;
    trailingBytes: number;
  };
};

export type VerificationResult =
  | { status: "inspected"; signatures: SignatureResult[] }
  | { status: "password-required" | "incorrect-password" | "open-failed"
      | "none-detected" | "discovery-failed" | "limit-exceeded" };
