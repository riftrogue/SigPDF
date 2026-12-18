import "@sigpdf/engine/vite";
import { maxPdfBytes, verifyPdf } from "@sigpdf/engine";
import { inspectionInput } from "./input";

const sample = document.querySelector("select")!;

const file = document.querySelector<HTMLInputElement>("#pdf")!;
const password = document.querySelector<HTMLInputElement>("#password")!;
const button = document.querySelector("button")!;
const output = document.querySelector("output")!;
const ready = "Ready to check signed bytes locally.";

async function inspect(selected: File | undefined, secret: string): Promise<string> {
  if (selected && selected.size > maxPdfBytes) return "Choose a PDF up to 10 MiB.";
  const { bytes, ...options } = await inspectionInput(selected, sample.value);
  const result = await verifyPdf(bytes, { password: secret, ...options });
  if (result.status === "password-required") return "Password required.";
  if (result.status === "incorrect-password") return "Incorrect password. Try again.";
  if (result.status === "open-failed") return "Could not open this PDF.";
  if (result.status === "none-detected") return "No signatures detected. The result is inconclusive.";
  if (result.status !== "inspected") return "Signature discovery incomplete. Result unknown.";
  const lines = [`PDF opened · ${result.signatures.length} found`];
  if (options.trustStore) lines.push("Synthetic test root · This sample only");
  for (const [i, check] of result.signatures.entries()) {
    lines.push(`\nSignature ${i + 1}`, `Signed-byte integrity: ${check.integrity}`,
      `Certificate trust: ${check.trust}`, `Overall validity: ${check.validity}`);
    if (check.algorithm) lines.push(`Algorithm: ${check.algorithm.scheme} · ${check.algorithm.hash}`);
    if (check.signer) {
      const name = check.signer.commonName?.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, " ").slice(0, 120);
      lines.push(`Certificate name: ${name || "Unavailable"}`);
    }
    const item = check.details;
    if (item) {
      if (item.trailingBytes > 0) lines.push("Later bytes are outside this signature.");
      lines.push(
        `Format: ${item.subFilter?.replace(/[^a-zA-Z0-9._-]/g, "?").slice(0, 64) ?? "Unknown"}`,
        `ByteRange: [${item.byteRange.join(" ")}]`,
        `Contents: ${item.contentsLength} bytes including padding`,
      );
    }
  }
  return lines.join("\n");
}

button.disabled = false;
output.textContent = ready;
sample.onchange = () => {
  output.textContent = ready;
};
file.onchange = () => {
  sample.disabled = Boolean(file.files?.length);
  output.textContent = ready;
  password.value = "";
};
document.querySelector("form")!.onsubmit = async event => {
  event.preventDefault();
  sample.disabled = button.disabled = file.disabled = password.disabled = true;
  output.textContent = "Inspecting locally…";
  try {
    const pending = inspect(file.files?.[0], password.value);
    password.value = "";
    output.textContent = await pending;
  } catch {
    output.textContent = "Inspection failed. Result unknown.";
  } finally {
    sample.disabled = Boolean(file.files?.length);
    button.disabled = file.disabled = password.disabled = false;
  }
};
