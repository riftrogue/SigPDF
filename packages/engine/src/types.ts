export type IntegrityResult = {
  integrity: "passed" | "failed" | "unsupported" | "indeterminate";
  trust: "unchecked";
  signer?: { commonName: string | null; certificate: Uint8Array };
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
