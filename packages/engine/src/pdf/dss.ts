import { fromDER } from "asn1js";
import { CertificateRevocationList, OtherRevocationInfoFormat, type SignedData } from "pkijs";
import type { RevocationResult } from "../types.ts";
import { dictionary, readSection, readUpdates, reference, requireValue } from "./classic.ts";

export type Dss = {
  status: RevocationResult["dssStatus"];
  entries: NonNullable<SignedData["crls"]>;
};

/** Read global DSS arrays from the latest classic snapshot. Never import PDF trust anchors. */
export function readDss(bytes: Uint8Array): Dss {
  const entries: Dss["entries"] = [];
  try {
    const first = readSection(bytes, 0, Math.min(bytes.length, 512 * 1024), undefined, true);
    requireValue(!first.trailer["/Prev"] && !first.trailer["/Encrypt"]);
    const sections = [first, ...readUpdates(bytes, first)].reverse();
    function resolve(id: string) {
      const section = sections.find(s => s.objects.has(id));
      requireValue(section);
      return { dict: dictionary(section.objects.get(id)), stream: section.streams.get(id) };
    }
    const catalog = resolve(reference(first.trailer["/Root"]));
    requireValue(!catalog.stream && catalog.dict["/Type"] === "/Catalog");
    const value = catalog.dict["/DSS"];
    if (value === undefined) return { status: "absent", entries };
    const store = typeof value === "string" ? resolve(reference(value)) : { dict: dictionary(value), stream: undefined };
    requireValue(!store.stream && (!store.dict["/Type"] || store.dict["/Type"] === "/DSS"));
    let partial = false;
    let remaining = 8;
    for (const name of ["/OCSPs", "/CRLs"]) {
      const refs = store.dict[name];
      if (refs === undefined) continue;
      if (!Array.isArray(refs)) { partial = true; continue; }
      for (const ref of refs) {
        if (!remaining) { partial = true; break; }
        remaining--;
        try {
          const { dict, stream } = resolve(reference(ref));
          requireValue(stream && stream.length <= 128 * 1024 && Object.keys(dict).length === 1);
          const decoded = fromDER(stream, { maxDepth: 24, maxNodes: 4096 });
          requireValue(decoded.offset === stream.length);
          // Normalize the PDF OCSPResponse to the same wrapper as CMS RFC 5940.
          entries.push(name === "/CRLs" ? new CertificateRevocationList({ schema: decoded.result }) :
            new OtherRevocationInfoFormat({ otherRevInfoFormat: "1.3.6.1.5.5.7.16.2", otherRevInfo: decoded.result }));
        } catch {
          partial = true;
        }
      }
    }
    return { status: partial ? "partial" : "extracted", entries };
  } catch {
    return { status: "unsupported", entries: [] };
  }
}
