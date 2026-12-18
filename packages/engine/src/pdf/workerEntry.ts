// For use inside a dedicated browser worker only. PDF.js detects the bundled
// handler and runs it in this worker without a nested worker or a remote URL.
import "pdfjs-dist/legacy/build/pdf.worker.min.mjs";
export { maxPdfBytes, verifyPdf } from "../index.ts";
