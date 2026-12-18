import type { PDFDocumentProxy } from "pdfjs-dist/legacy/build/pdf.mjs";

export type Candidate = {
  status: "extracted";
  byteRange: [0, number, number, number];
  subFilter: string | null;
  laterUpdates: number | null;
  /** Raw /Contents, including any reserved padding. */
  contents: Uint8Array;
} | { status: "unsupported" };

export type Discovery =
  | { status: "candidates"; signatures: Candidate[] }
  | { status: "none-detected" | "discovery-failed" | "limit-exceeded" };

const maxSlot = 256 * 1024;
const maxTotal = 4 * 1024 * 1024;

function extract(bytes: Uint8Array, metadata: object, remaining: number): Candidate | "limit-exceeded" {
  const unsupported = { status: "unsupported" } as const;
  if (!("byteRange" in metadata)) return unsupported;
  const range = metadata.byteRange;
  if (!Array.isArray(range) || range.length !== 4 || !range.every(Number.isSafeInteger)) {
    return unsupported;
  }
  const [zero, start, end, length] = range;
  if (zero !== 0 || start <= 0 || end - start < 4 || end - start > 2 * maxSlot + 2 ||
      length <= 0 || end > bytes.length - length) return unsupported;

  // Encrypted PDFs may yield decrypted garbage via PDF.js getSignatureData.
  // Support only a single gap containing a direct, contiguous hex string.
  const prefix = String.fromCharCode(...bytes.subarray(Math.max(0, start - 64), start));
  if (!/\/Contents[\0\t\n\f\r ]*$/.test(prefix) ||
      bytes[start] !== 60 || bytes[end - 1] !== 62 || (end - start) % 2) return unsupported;
  const size = (end - start - 2) / 2;
  if (size > remaining) return "limit-exceeded";
  const contents = new Uint8Array(size);
  for (let i = 0; i < contents.length; i++) {
    const offset = start + 1 + i * 2;
    const high = hexDigit(bytes[offset]!);
    const low = hexDigit(bytes[offset + 1]!);
    if (high < 0 || low < 0) return unsupported;
    contents[i] = high * 16 + low;
  }
  const count = "modificationsAfterSignature" in metadata ? metadata.modificationsAfterSignature : null;
  return {
    status: "extracted",
    laterUpdates: typeof count === "number" && Number.isSafeInteger(count) && count >= 0 ? count : null,
    byteRange: [0, start, end, length],
    subFilter: "subFilter" in metadata && typeof metadata.subFilter === "string"
      ? metadata.subFilter : null,
    contents,
  };
}

/** Supply the unchanged bytes used to open this document. Discovery is not validation. */
export async function discoverSignatures(
  document: Pick<PDFDocumentProxy, "getSignatures">,
  bytes: Uint8Array,
): Promise<Discovery> {
  try {
    const metadata = await document.getSignatures();
    // PDF.js can silently skip malformed fields. Never infer "unsigned" here.
    if (!metadata?.length) return { status: "none-detected" };
    if (metadata.length > 32) return { status: "limit-exceeded" };
    const signatures: Candidate[] = [];
    let remaining = maxTotal;
    for (const item of metadata) {
      const candidate = extract(bytes, item, remaining);
      if (candidate === "limit-exceeded") return { status: "limit-exceeded" };
      if (candidate.status === "extracted") remaining -= candidate.contents.length;
      signatures.push(candidate);
    }
    return { status: "candidates", signatures };
  } catch {
    return { status: "discovery-failed" };
  }
}

function hexDigit(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}
