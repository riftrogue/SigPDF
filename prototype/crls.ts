// Optional build input produced by the separate refresh:crls command.
const snapshots = import.meta.glob<string[]>("../resources/trust-store/local-crls.json", {
  eager: true, import: "default",
});
const encoded = Object.values(snapshots)[0] ?? [];

export async function issuerLists(files: readonly Blob[]) {
  if (files.length + encoded.length > 8) return;
  const lists = encoded.map(text => Uint8Array.from(atob(text), c => c.charCodeAt(0)));
  let remaining = 1024 * 1024 - lists.reduce((sum, list) => sum + list.length, 0);
  for (const file of files) {
    if (file.size > 512 * 1024 || file.size > remaining) return;
    remaining -= file.size;
  }
  for (const file of files) lists.push(new Uint8Array(await file.arrayBuffer()));
  return lists;
}
