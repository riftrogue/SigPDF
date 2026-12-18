# SigPDF

SigPDF is a general-purpose TypeScript engine for checking digital signatures in local PDFs. The initial focus is Indian government and DSC-signed documents. The planned offline-first PWA will process files on the device without uploads, accounts or telemetry.

**Development version 0.0.1.** The current prototype checks signed bytes for a limited detached CMS profile. It cannot establish signer trust, complete coverage, permitted modifications or overall validity. Use synthetic test documents only.

## Local development

The workspace was tested with Node 24 and the pnpm version pinned in `package.json`.

```sh
corepack pnpm install --frozen-lockfile
corepack pnpm typecheck
corepack pnpm test
corepack pnpm phone
```

The last command builds the local test harness and serves it at [127.0.0.1:4173](http://127.0.0.1:4173/). Leave the file picker empty and try both samples with password `synthetic`. The original should pass the integrity check and the modified copy should fail. The harness has no offline cache yet.

## Workspace API

```ts
import { verifyPdf } from "@sigpdf/engine";

const result = await verifyPdf(bytes, { password: "synthetic" });
if (result.status === "inspected") {
  for (const signature of result.signatures) {
    const { integrity, chain, trust, modifications, validity } = signature;
    // Present each check separately. Certificate names are untrusted input.
  }
}
```

Pass a `Uint8Array` up to 10 MiB. Omit the options for unencrypted input. In a Vite browser entry, import `"@sigpdf/engine/vite"` once to configure the bundled PDF worker. The private package exports TypeScript source.

An inspection can return `password-required`, `incorrect-password`, `open-failed`, `discovery-failed`, `limit-exceeded` or `none-detected`. None establishes that the PDF is unsigned. For inspected signatures, failed integrity means invalid. All other overall results remain indeterminate.

For supported signatures, `signature.signer` exposes the original certificate bytes, subject, issuer, serial number, UTC validity dates, RSA key details and SHA-256 fingerprint. Treat all names as untrusted. The fingerprint identifies the certificate even when signed-byte integrity fails.

`signature.chain.certificates` contains the signer followed by each issuer the engine could link using embedded certificates. `signature.chain.status` explains where the search stopped. Even `self-signed-end` leaves trust unchecked. A missing issuer can mean the document omitted the root. See [chain building limits](ARCHITECTURE.md#embedded-certificate-chain-building).

## Project references

- [Requirements and standards](SRS.md)
- [Architecture, PDF.js limitations and supported CMS profile](ARCHITECTURE.md)
- [Milestones and Android test results](ROADMAP.md)
- [Contributor and agent instructions](AGENTS.md)

Package versions stay synchronized during early development. The first working release target is v0.1.0 and the stable target is v1.0.0. The project licence is pending dependency review.
