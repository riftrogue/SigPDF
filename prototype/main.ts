import { startInspection, type Reply } from "./run";

const sample = document.querySelector("select")!;

const file = document.querySelector<HTMLInputElement>("#pdf")!;
const crls = document.querySelector<HTMLInputElement>("#crls")!;
const password = document.querySelector<HTMLInputElement>("#password")!;
const button = document.querySelector<HTMLButtonElement>("form button")!;
const output = document.querySelector("output")!;
const panel = document.querySelector("section")!;
const report = document.querySelector<HTMLTextAreaElement>("#report")!;
const copy = document.querySelector<HTMLButtonElement>("#copy")!;
const feedback = document.querySelector("#feedback")!;
const ready = "Ready to check signed bytes locally.";

function clearReport() {
  panel.hidden = true;
  report.value = "";
  feedback.textContent = "";
}

copy.onclick = async () => {
  const text = report.value;
  if (!text || panel.hidden) return;
  try {
    await navigator.clipboard.writeText(text);
    if (report.value === text) feedback.textContent = "Diagnostics copied.";
  } catch {
    if (report.value !== text) return;
    report.focus();
    report.select();
    feedback.textContent = "Use your device’s Copy command on the selected text.";
  }
};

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
  clearReport();
  output.textContent = ready;
};
crls.onchange = () => {
  clearReport();
  output.textContent = ready;
};
file.onchange = () => {
  crls.value = "";
  crls.disabled = !file.files?.length;
  clearReport();
  sample.disabled = Boolean(file.files?.length);
  output.textContent = ready;
  password.value = "";
};
let active: ReturnType<typeof startInspection> | undefined;
window.addEventListener("pagehide", () => {
  active?.cancel();
  clearReport();
  file.value = crls.value = password.value = "";
  crls.disabled = true;
  sample.disabled = false;
  output.textContent = ready;
});
document.querySelector("form")!.onsubmit = async event => {
  event.preventDefault();
  if (active) {
    active.cancel();
    return;
  }
  clearReport();
  sample.disabled = crls.disabled = file.disabled = password.disabled = true;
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
    active = startInspection({
      selected: file.files?.[0], sample: sample.value, password: password.value,
      crls: Array.from(crls.files ?? []),
    });
    password.value = "";
    const reply = await active.promise;
    recordGap(performance.now());
    const timing = `\nElapsed: ${Math.round(previous - started)} ms · Longest frame gap: ${Math.round(longestGap)} ms`;
    switch (reply.kind) {
      case "local":
        output.textContent = "Local check complete. See diagnostics below." + timing;
        report.value = reply.report;
        panel.hidden = false;
        break;
      case "inspected":
        output.textContent = describe(reply) + timing;
        break;
      case "crl-limit": output.textContent = "CRL limit exceeded. Choose fewer or smaller lists. No result."; break;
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
    crls.disabled = !file.files?.length;
    button.textContent = "Check integrity";
  }
};
