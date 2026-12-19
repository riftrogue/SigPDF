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
  discovery: { crlUri: boolean; ocspUri: boolean; policyOids: string[] };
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

export type TimestampResult = {
  timestamp: "trusted" | "unchecked" | "absent" | "unsupported" | "failed" | "indeterminate";
  /** Only exposed after signature binding, token signature and certificate hash checks. */
  timestampEvidence?: {
    tokenIntegrity: "passed";
    claimedTime: string;
    policyOid: string;
    policyAccepted: boolean;
    authorityPath: PathValidation;
    revocation: RevocationResult["revocation"];
    currentAuthorityPath: PathValidation;
    currentRevocation: RevocationResult["revocation"];
  };
};

export type IntegrityResult = TimestampResult & {
  algorithm?: SignatureAlgorithm;
  /** Signed ESS reference to the selected certificate, independent of path trust. */
  certificateBinding?: "matched" | "mismatch" | "missing" | "unsupported" | "indeterminate";
  adobeRevocation?: "unchecked" | "evaluated";
  cmsLimit?: "node-count" | "nesting-depth" | "certificate-count";
  chain: CertificateChain;
  integrity: "passed" | "failed" | "unsupported" | "indeterminate";
  signer?: SignerCertificate;
};

export type VerificationPolicy = "current-time" | "historical" | "long-term";

export type VerifyOptions = {
  policy?: VerificationPolicy;
  /** Complete DER CRLs for the document signer path. Never used as trust anchors. */
  issuerCrls?: readonly Uint8Array[];
  password?: string;
  /** Explicit TSA anchors only. Disabled by default. */
  timestampTrustStore?: TrustStore;
  /** Explicit RFC 3161 policy OIDs accepted by the application. Empty by default. */
  timestampPolicyOids?: readonly string[];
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

export type RevisionChange = {
  update: number;
  objectRef: string;
  kind: "page-geometry" | "page-content" | "field-value" | "stream" | "other";
};

/** Coverage describes declared byte spans, independently of cryptographic integrity. */
export type RevisionAnalysis = {
  coverage: "current-file" | "earlier-revision" | "partial" | "indeterminate";
  modifications: "no-later-bytes" | "incremental-update" | "trailing-data" | "indeterminate";
  modificationPermission: "not-applicable" | "indeterminate" | "permitted" | "prohibited";
  changes?: RevisionChange[];
  policy?: {
    docMDP?: 1 | 2 | 3;
    fieldMDP?: { action: "All" | "Include" | "Exclude"; fields: string[] };
  };
  laterUpdates: number | null;
};

export type RevocationCheck = {
  crl?: { number: string; thisUpdate: string; nextUpdate: string | null; tbsDigest: string;
    freshness: "fresh" | "invalid-window" | "future" | "expired" | "publication-overdue" | "age-limit" };
  certificateIndex: number;
  origin: "cms" | "dss" | "adobe" | "local";
  source: "ocsp" | "crl" | "other";
  status: "good" | "revoked" | "unknown" | "stale" | "unsupported" | "unverified" | "unrelated";
};

export type RevocationResult = {
  dssStatus: "absent" | "extracted" | "unsupported" | "partial";
  revocation: "unknown" | "good" | "revoked";
  revocationReason: "missing" | "path-unresolved" | "limit-exceeded" | "incomplete" | "crl-conflict" | "checked";
  /** Indexed in signer-first order. Excludes the configured trust anchor. */
  certificateRevocation: ("unknown" | "good" | "revoked")[];
  revocationChecks: RevocationCheck[];
};

export type SignatureFailure =
  | "integrity-failed" | "certificate-binding-mismatch" | "certificate-untrusted" | "certificate-revoked" | "modification-prohibited";

export type UnresolvedCheck =
  | "extraction-unsupported" | "integrity-unsupported" | "integrity-indeterminate"
  | "trust-indeterminate" | "coverage-partial" | "coverage-indeterminate"
  | "permission-indeterminate" | "revocation-unknown"
  | "pdf-binding-unconfirmed" | "historical-time-unestablished" | "policy-unsupported";

export type VerificationWarning =
  | "exact-signing-time-unknown"
  | `timestamp-${Exclude<TimestampResult["timestamp"], "trusted">}`;

export type SignatureDecision = {
  verificationPolicy: VerificationPolicy;
  policyVersion: "0.0.9";
  policyTime: string | null;
  certificateValidity: "passed" | "failed" | "unknown";
  pdfBinding: "confirmed" | "unconfirmed";
  pdfBindingReason: "verified" | "candidate-count" | "extraction" | "revision" | "size-limit"
    | "classic-structure" | "field" | "widget" | "signature-dictionary" | "ambiguous-objects";
  warnings: VerificationWarning[];
  validity: "valid" | "invalid" | "indeterminate" | "unsupported";
  failures: SignatureFailure[];
  unresolved: UnresolvedCheck[];
};

export type DocumentDecision = {
  validity: SignatureDecision["validity"];
  /** Zero-based positions in signatures. A signature may appear in both lists. */
  invalidSignatureIndices: number[];
  unresolvedSignatureIndices: number[];
};

export type SignatureResult = IntegrityResult & PathValidation & RevisionAnalysis & RevocationResult & SignatureDecision & {
  /** Separate signer checks at the trusted token time, never an exact signing date. */
  atTimestamp?: PathValidation & RevocationResult;
  trustStore: TrustStoreStatus;
  extraction: "unsupported" | "extracted";
  extractionIssue?: "shared-contents";
  details?: {
    byteRange: [0, number, number, number];
    subFilter: string | null;
    contentsLength: number;
    trailingBytes: number;
  };
};

export type VerificationResult =
  | { status: "inspected"; document: DocumentDecision; signatures: SignatureResult[] }
  | { status: "password-required" | "incorrect-password" | "open-failed"
      | "none-detected" | "discovery-failed" | "limit-exceeded" };
