// Public certificate identities for diagnostics and CRL age limits only.
// None of these entries authorizes a certificate path.
export const issuers = [
  { id: "cca-india-2022", publicationHours: 168, maxAgeHours: 720,
    pin: "9A:3F:D3:17:67:98:E8:42:DD:CB:12:C2:62:F1:1C:FA:CC:A7:0A:8B:84:C6:EA:6F:DA:30:84:2A:95:A9:4C:D8" },
  { id: "capricorn-ca-2022", publicationHours: 24, maxAgeHours: 24,
    pin: "E3:02:C8:E2:48:1E:9F:12:67:B0:6E:92:74:25:39:C6:C3:6B:A9:DB:C4:CB:8C:31:5C:8D:58:20:B7:24:91:B2" },
  { id: "capricorn-document-signer-2022", publicationHours: 24, maxAgeHours: 24,
    pin: "7C:1C:A6:9F:26:05:44:12:14:8E:F3:81:F4:5B:B9:19:69:8D:55:AF:FC:43:57:83:CD:66:22:BD:7E:A3:4F:00" },
  { id: "signx-ca-2022", maxAgeHours: 168,
    pin: "A8:D6:36:3A:FE:B8:FE:0F:C8:B6:27:02:29:54:D5:68:18:72:EA:4D:99:8E:59:B3:D8:39:5A:BC:C3:95:34:52" },
  { id: "signx-organization-2022", maxAgeHours: 168,
    pin: "60:2A:9A:1E:55:BF:49:0F:5F:21:89:6B:A9:58:F4:66:6E:2B:08:5E:78:C0:60:FD:51:D7:46:00:13:7F:E7:03" },
  { id: "ncode-ca-2022", publicationHours: 24, maxAgeHours: 24,
    pin: "89:27:73:00:F4:CA:85:11:D6:B4:58:5D:62:C4:FF:6F:76:54:77:16:99:28:C5:BE:F4:9A:88:95:8A:39:25:95" },
  { id: "ncode-dsc-2022", publicationHours: 24, maxAgeHours: 24,
    pin: "EA:25:D9:B6:3D:0B:D9:0F:A7:4E:96:24:EE:94:F1:8C:9E:F9:30:C5:5A:2F:3B:05:E0:6A:63:4A:86:BD:9B:29" },
] as const;

export function issuerProfile(fingerprint: string | null) {
  return issuers.find(profile => profile.pin === fingerprint);
}

/** A public issuer label never establishes path trust or subscriber identity. */
export function recognizedIssuer(fingerprint: string | null) {
  return issuerProfile(fingerprint)?.id;
}
