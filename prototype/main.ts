import { startInspection, type Reply } from "./run";

const sample = document.querySelector("select")!;

const file = document.querySelector<HTMLInputElement>("#pdf")!;
const password = document.querySelector<HTMLInputElement>("#password")!;
const button = document.querySelector("button")!;
const output = document.querySelector("output")!;
const ready = "Ready to check signed bytes locally.";

function describe({ result, sampleTrust }: Extract<Reply, { kind: "inspected" }>): string {
  if (result.status === "password-required") return "Password required.";
  if (result.status === "incorrect-password") return "Incorrect password. Try again.";
  if (result.status === "limit-exceeded") return "Verification limit exceeded. Result unknown.";
  if (result.status === "open-failed") return "Could not open this PDF.";
  if (result.status === "none-detected") return "No signatures detected. The result is inconclusive.";
  if (result.status !== "inspected") return "Signature discovery incomplete. Result unknown.";
  const lines = [`PDF opened · ${result.signatures.length} found`];
  if (sampleTrust) lines.push("Synthetic test root · This sample only");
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
let active: ReturnType<typeof startInspection> | undefined;
window.addEventListener("pagehide", () => active?.cancel());
document.querySelector("form")!.onsubmit = async event => {
  event.preventDefault();
  if (active) {
    active.cancel();
    return;
  }
  sample.disabled = file.disabled = password.disabled = true;
  button.textContent = "Cancel inspection";
  output.textContent = "Inspecting locally…";
  const started = performance.now();
  let previous = started;
  let longestGap = 0;
  function recordGap(now: number) {
    longestGap = Math.max(longestGap, now - previous);
    previous = now;
  }
  function sampleFrame() {
    recordGap(performance.now());
    frame = requestAnimationFrame(sampleFrame);
  }
  let frame = requestAnimationFrame(sampleFrame);
  try {
    active = startInspection({ selected: file.files?.[0], sample: sample.value, password: password.value });
    password.value = "";
    const reply = await active.promise;
    recordGap(performance.now());
    switch (reply.kind) {
      case "inspected":
        output.textContent = describe(reply) +
          `\nElapsed: ${Math.round(previous - started)} ms · Longest frame gap: ${Math.round(longestGap)} ms`;
        break;
      case "oversized": output.textContent = "Choose a PDF up to 10 MiB."; break;
      case "cancelled": output.textContent = "Inspection cancelled. No result."; break;
      case "timeout": output.textContent = "Inspection timed out after 30 seconds. Result unknown."; break;
      case "failed": output.textContent = "Inspection failed. Result unknown."; break;
    }
  } catch {
    output.textContent = "Inspection failed. Result unknown.";
  } finally {
    cancelAnimationFrame(frame);
    active = undefined;
    password.value = "";
    sample.disabled = Boolean(file.files?.length);
    file.disabled = password.disabled = false;
    button.textContent = "Check integrity";
  }
};
