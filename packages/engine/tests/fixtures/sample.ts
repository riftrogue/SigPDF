import encoded from "./signed.txt?raw";

export function sampleBytes(tampered: boolean): Uint8Array {
  const bytes = Uint8Array.from(atob(encoded.trim()), c => c.charCodeAt(0));
  // Change the synthetic page width from 200 to 300 without shifting any offsets.
  if (tampered) {
    const position = String.fromCharCode(...bytes).indexOf("200 200 ]");
    if (position < 0) throw new Error("Sample page dimensions unavailable");
    bytes[position] = 51;
  }
  return bytes;
}
