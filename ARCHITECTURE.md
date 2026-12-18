# SigPDF architecture

This proposed design supports the [software requirements](SRS.md). The [roadmap](ROADMAP.md) identifies when to validate each component.

## Package boundaries

| Location | Responsibility | Proposed technology |
| --- | --- | --- |
| `packages/engine` | Discover signatures, verify signed bytes, evaluate trust and revisions, and return typed results | Strict TypeScript, PKI.js, ASN1.js, Web Crypto API |
| PDF adapter within the engine | Isolate PDF parsing, password handling, signature extraction and revision access | PDF.js (provisional) |
| `packages/export` | Generate separate reports or labelled printable derivatives | pdf-lib (provisional) |
| `apps/web` | Handle local input, preview, results, downloads and offline operation | HTML, CSS, TypeScript, Vite, Web Workers and a service worker |
| `resources/trust-store` | Maintain versioned trust anchors, fingerprints and source metadata | Bundled certificate files and metadata |

The web app calls the engine and export package independently. The engine has no dependency on export, browser UI, rendering or storage. Runtime-specific crypto and parsing capabilities sit behind adapters.

## Target local verification flow

1. The web app reads the selected file locally and preserves the original bytes for download. A worker runs verification independently of preview rendering.
2. The engine accepts a `Uint8Array`, optional password and configuration. The PDF adapter opens the document and locates signatures. It must preserve offsets into the original input even when parsing requires decryption.
3. The engine validates byte ranges before reading them and verifies CMS integrity over the corresponding original bytes. It evaluates certificate trust, time evidence, coverage, revisions and revocation separately.
4. The UI displays the structured results according to [SRS section 3](SRS.md#3-functional-requirements). Export creates a separate output without modifying the original.

The service worker caches only application assets and bundled trust data. Documents, passwords and verification results stay out of persistent caches. The initial design performs no online verification requests.

## Tooling and deployment

The pnpm workspace discovers packages under `packages/*`. Run `corepack pnpm install` from the root, then `corepack pnpm typecheck` for engine sources and `corepack pnpm test` for Vitest. The engine uses strict TypeScript with ES2022 libraries and no ambient browser or Node globals. Tests are outside the engine type check. PDF.js declarations reference DOM types, so TypeScript skips declaration-file checking while checking engine source strictly.

### Current API boundary

The private workspace package exports TypeScript source through `@sigpdf/engine`. Its `verifyPdf(bytes, options)` function owns opening, discovery, sequential integrity checks, result interpretation and cleanup. The prototype consumes the same entry point as other callers. PDF.js document handles and candidate objects stay internal so callers cannot accidentally combine a signature extracted from one document with bytes from another.

The API snapshots up to 10 MiB before the first await. This protects the signed spans if a caller reuses its buffer. PDF.js receives a separate transferable copy. Each signature needs another contiguous buffer for Web Crypto. Benchmark these allocations before optimizing. The optional `@sigpdf/engine/vite` import configures the local browser worker separately so Node consumers never load Vite asset imports. A distribution build and other runtime adapters are future work.

### PDF opening prototype

The adapter uses the PDF.js legacy build. The engine closes successful opens in a finally block. Treat `open-failed` as unresolved. Opening a document establishes neither signature presence nor validity.

### Signature discovery prototype

Run `corepack pnpm phone` to build and serve the test page on this device at `http://127.0.0.1:4173/`. Leave the file picker empty and try a blank password, a wrong password and then `synthetic`. The original sample should pass signed-byte integrity. Switch to the tampered copy and enter the same password to see integrity fail. Both samples have one signature with 4096 bytes of padded contents. Use only test files. The preview serves built assets on loopback. The page has no upload endpoint and blocks outbound connections via its content security policy.

In Node, PDF.js 6.5.438 returned the expected ranges from `getSignatures()` for the signed AES-128 fixture. Its `getSignatureData()` PKCS#7 bytes differed from the raw signature slot. The adapter therefore reads the gap from the unchanged input. It supports two nonempty ranges beginning at zero with a single contiguous hex string immediately following a literal `/Contents` key. It retains padding. This local syntax check cannot establish that the gap belongs to the correct signature dictionary. PDF.js can omit malformed fields. Empty discovery stays inconclusive.

The prototype limits input to 10 MiB in the page and engine, candidate count to 32 after discovery and each decoded slot to 128 KiB. These limits do not bound parser memory or execution time. The original sample opened and yielded the expected signature ranges in a phone browser. The Android browser results are recorded in the [roadmap](ROADMAP.md). General document compatibility remains unconfirmed.

### CMS integrity prototype

ASN1.js decodes one CMS object with zero padding. PKI.js uses Web Crypto to check the concatenated original spans. The supported profile is detached adbe.pkcs7.detached with one RSA PKCS#1 v1.5 SHA-256 signer and a unique embedded certificate matching issuer and serial. Embedded payloads are rejected to prevent substitution of the signed PDF bytes. Tests cover direct signatures and CMS signed attributes. The engine returns the signer certificate and treats its name as untrusted.

A cryptographic mismatch fails integrity. Unsupported profiles and inconclusive parsing or crypto errors cannot pass. A pass applies only to the declared spans. It cannot establish signature dictionary binding, PDF coverage, trust, time validity, revocation or permitted revisions. These checks remain pending. The prototype copies the signed spans into memory for Web Crypto and runs CMS parsing on the main thread.

GitHub Actions is planned for CI. The web app should build to self-hostable static files. Cloudflare Pages is a proposed hosting option.

## Decisions to validate

- Confirm the PDF adapter exposes encrypted signatures, original byte ranges and revision information. Record missing capabilities and affected result states.
- Evaluate encrypted input handling and derivative labelling before adopting an export library.
- Document trust anchor sources, fingerprints and versions before enabling trust decisions. Embedded certificates alone cannot establish trust.
