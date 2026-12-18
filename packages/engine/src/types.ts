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
    | { oid: string; algorithm: "EC"; curve: "P-256" | "P-384" | "P-521" }
    | { oid: string; algorithm: "unsupported" };
  fingerprintSha256: string | null;
};

export type SignerCertificate = CertificateDetails;

/** Only supply anchors from trusted application configuration, never from a PDF. */
export type TrustStore = {
  version: string;
  anchors: readonly { id: string; certificate: Uint8Array; fingerprintSha256: string }[];
};

export type TrustStoreStatus =
  | { status: "loaded"; version: string }
  | { status: "disabled" | "unavailable" };

/** Candidate path in signer-first order. Finding a configured root does not validate a path. */
export type CertificateChain = {
  anchor?: { id: string; fingerprintSha256: string };
  status: "anchor-found" | "not-built" | "self-signed-end" | "issuer-missing" | "signature-mismatch"
    | "ambiguous" | "cycle" | "unsupported" | "indeterminate" | "limit-exceeded";
  certificates: CertificateDetails[];
};

export type SignatureAlgorithm = {
  scheme: "RSASSA-PKCS1-v1_5" | "RSA-PSS" | "ECDSA";
  hash: "SHA-256" | "SHA-384" | "SHA-512";
};

export type IntegrityResult = {
  algorithm?: SignatureAlgorithm;
  chain: CertificateChain;
  integrity: "passed" | "failed" | "unsupported" | "indeterminate";
  signer?: SignerCertificate;
};

export type VerifyOptions = {
  password?: string;
  /** Omit for the bundled store, pass null for embedded certificates only. */
  trustStore?: TrustStore | null;
};

export type TrustIssue = {
  code: "store-disabled" | "store-unavailable" | "anchor-missing" | "untrusted-root"
    | "incomplete-path" | "invalid-certificate" | "not-yet-valid" | "expired"
    | "signer-is-ca" | "issuer-not-ca" | "key-usage" | "extended-key-usage"
    | "path-length" | "duplicate-extension" | "unsupported-extension";
  /** Zero is the signer. Store-level issues have no index. */
  certificateIndex?: number;
  extensionOid?: string;
};

export type PathValidation = {
  trust: "trusted" | "untrusted" | "indeterminate";
  evaluatedAt: string;
  trustIssues: TrustIssue[];
};

export type SignatureResult = IntegrityResult & PathValidation & {
  revocation: "unknown";
  timestamp: "unchecked";
  trustStore: TrustStoreStatus;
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
