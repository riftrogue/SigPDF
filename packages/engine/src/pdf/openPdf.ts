import {
  getDocument,
  PasswordException,
  PasswordResponses,
  type PDFDocumentProxy,
} from "pdfjs-dist/legacy/build/pdf.mjs";

export type OpenPdfResult =
  | { status: "opened"; document: PDFDocumentProxy; close: () => Promise<void> }
  | { status: "password-required" | "incorrect-password" | "open-failed" };

/** Opening a PDF makes no claim about its signatures. Close successful opens in finally. */
export async function openPdf(bytes: Uint8Array, password?: string): Promise<OpenPdfResult> {
  // PDF.js can transfer the entire buffer to its worker. Copy even Buffer views.
  const task = getDocument({
    data: new Uint8Array(bytes),
    password,
    stopAtErrors: true,
    useWorkerFetch: false,
    verbosity: 0,
  });

  try {
    const document = await task.promise;
    return { status: "opened", document, close: () => task.destroy() };
  } catch (error) {
    await task.destroy();
    if (error instanceof PasswordException) {
      if (error.code === PasswordResponses.NEED_PASSWORD) return { status: "password-required" };
      if (error.code === PasswordResponses.INCORRECT_PASSWORD) return { status: "incorrect-password" };
    }
    return { status: "open-failed" };
  }
}
