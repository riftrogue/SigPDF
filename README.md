# SigPDF

SigPDF is a general-purpose TypeScript engine for checking digital signatures in local PDFs. The initial focus is Indian government and DSC-signed documents. The planned offline-first PWA will process files on the device without uploads, accounts or telemetry.

**Development version 0.0.9.** The engine checks signed bytes and current certificate paths for supported RSA and ECDSA profiles. Coverage, revision, timestamp and revocation checks are incomplete. A positive verdict applies only to the narrow supported verification policy. Use synthetic documents for local testing.

## Repository layout

| Path | Purpose |
| --- | --- |
| [packages/engine](packages/engine) | Standalone TypeScript verification engine, tests and synthetic fixtures |
| [resources/trust-store](resources/trust-store) | Public certificate, provenance and offline bundle generator |
| [prototype](prototype) | Local browser test harness for phones and desktops. The production PWA is planned. |

## Local development

The workspace was tested with Node 24 and the pnpm version pinned in `package.json`.

```sh
corepack pnpm install --frozen-lockfile
```

To check the engine independently of the browser harness, run the following from the workspace root.

```sh
corepack pnpm exec tsc --noEmit
node resources/trust-store/bundle.mjs --check
corepack pnpm exec vitest run packages/engine/tests
```

### Full workspace and local browser testing

```sh
corepack pnpm typecheck
corepack pnpm test
corepack pnpm test:worker
corepack pnpm bench
corepack pnpm phone
```

The last command builds the local test harness and serves it at [127.0.0.1:4173](http://127.0.0.1:4173/). Leave the file picker empty and try the samples with password `synthetic`. The original should pass the integrity check and the modified copy should fail. Both use an untrusted self-signed certificate, so overall validity is invalid under the default policy. The third option, **Trusted test chain · ECDSA**, uses an isolated synthetic root. Expect passed integrity, trusted path and indeterminate overall validity. Selecting a local file always restores the normal trust store. The harness has no offline cache yet.

For a selected file, the worker returns only fixed diagnostic labels, recognized public issuer profiles and counts. Review the text before using **Copy diagnostics**. This places the summary on the device clipboard. Keep the file, password and screenshots private. A missing signature is inconclusive. The report cannot establish whether a document belongs to a particular issuer.

Keep the tab visible while checking the elapsed time and longest gap between animation callbacks. The measurement includes worker startup and the partial intervals at the beginning and end. Background tabs can inflate the gap. Try **Cancel inspection** during a run, then enter the password again and retry. The harness stops a job after 30 seconds.

The worker smoke test runs the built bundle in Node with simulated browser messaging. The benchmark measures the engine separately using synthetic PDFs. See [reliability measurements](ROADMAP.md#3-reliability-fr-0107).

To include selected public Indian issuer lists, run `corepack pnpm refresh:crls` before `corepack pnpm phone`. Only the explicit refresh contacts issuer repositories. Refreshing replaces a local, ignored snapshot. The phone build works without it. See [sources, report order and freshness limits](resources/trust-store/README.md#optional-offline-revocation-lists).

## Workspace API

```ts
import { verifyPdf } from "@sigpdf/engine";

const result = await verifyPdf(bytes, { password: "synthetic" });
if (result.status === "inspected") {
  const { validity, invalidSignatureIndices, unresolvedSignatureIndices } = result.document;
  for (const signature of result.signatures) {
    const { integrity, trust, trustIssues, failures, unresolved } = signature;
    // Present each check separately. Certificate names are untrusted input.
  }
}
```

Pass a `Uint8Array` up to 10 MiB. Omit the options for unencrypted input. In a Vite browser entry, import `"@sigpdf/engine/vite"` once to configure the bundled PDF worker. The private package exports TypeScript source.

An inspection can return `password-required`, `incorrect-password`, `open-failed`, `discovery-failed`, `limit-exceeded` or `none-detected`. None establishes that the PDF is unsigned.

For inspected documents, `result.document.validity` is `invalid` if any signature fails, then `unsupported` for unsupported profiles, then `indeterminate` for unresolved requirements. Only a nonempty set of passing signatures can be `valid`. Both index lists refer to zero-based positions in `result.signatures`. A signature can have both conclusive `failures` and `unresolved` checks. See the [decision rules](ARCHITECTURE.md#verification-decisions) for how to interpret the codes.

The engine recognizes `adbe.pkcs7.detached` and a limited [`ETSI.CAdES.detached` profile](ARCHITECTURE.md#detached-cades-certificate-binding). For CAdES, `signature.certificateBinding` reports whether the signed reference matches the selected certificate. A match alone establishes neither trust nor full PAdES compliance.

`signature.algorithm` identifies the supported CMS scheme and hash. The engine handles detached RSA PKCS#1 v1.5, RSA-PSS and ECDSA signatures with SHA-256, SHA-384 and SHA-512. See the [algorithm limits](ARCHITECTURE.md#signature-algorithms) for supported keys and parameters.

For supported signatures, `signature.signer` exposes the original certificate bytes, subject, issuer, serial number, UTC validity dates, RSA or EC key details and SHA-256 fingerprint. Treat all names as untrusted. The fingerprint identifies the certificate even when signed-byte integrity fails.

`signature.chain.certificates` contains the signer followed by each issuer the engine could link from the document and the configured store. `signature.chain.status` explains where the search stopped. A self-signed endpoint outside the loaded store is untrusted. A missing issuer can mean the document omitted the root. See [chain building limits](ARCHITECTURE.md#embedded-certificate-chain-building).

For offline issuer lists, pass `verifyPdf(bytes, { password, issuerCrls: [signerIssuerDer, parentIssuerDer] })`. Each element is a complete DER-encoded CRL in a Uint8Array. Supply up to eight lists, 512 KiB each and 1 MiB combined. The engine checks them against the current document signer path and reports `origin: "local"`. The caller supplies the bytes. The phone harness accepts additional DER files for local PDFs. The same limits apply to the combined set.

[Offline revocation checks](ARCHITECTURE.md#offline-revocation-prototype) use supported OCSP responses and CRLs from CMS, [signed Adobe CRL archives](ARCHITECTURE.md#large-signed-revocation-archives) or the global PDF DSS arrays. Each check identifies its origin. The engine accepts a limited set of delegated OCSP responders. See `dssStatus` for extraction limitations. `revocationChecks` reports each observation and `revocationReason` explains the aggregate. Missing evidence stays unknown. When `adobeRevocation` is `evaluated`, inspect checks with `origin` set to `adobe` for the outcomes. A stale archive leaves current status unresolved unless other fresh evidence is available. A good result covers the checked path only and cannot establish overall validity.

For [supported signature timestamps](ARCHITECTURE.md#signature-timestamp-prototype), pass a separate `timestampTrustStore` to evaluate the timestamp authority. Set `timestampPolicyOids` to the exact policy OIDs your application accepts. Both settings default to empty. Never populate them from PDF contents.

`timestampEvidence` reports the token time, policy approval and authority checks. A trusted token establishes that the signature existed by that time. When signed-byte integrity also passes, `signature.atTimestamp` reports the document signer’s certificate path and revocation checks at the token time. The top-level checks still describe today. Set `verifyPdf(bytes, { policy: "historical" })` to evaluate at the trusted token instant using the configured anchors. The default `current-time` policy warns about absent timestamps. The reserved `long-term` policy is unsupported. See `verificationPolicy`, `policyVersion`, `policyTime`, `certificateValidity`, `certificateRevocation`, `pdfBinding` and `warnings`. A positive verdict requires a single signature with confirmed classic PDF field binding. It provides no assertion about UIDAI authorization or the exact signing time.

Each signature reports `coverage`, `modifications`, `laterUpdates` and `modificationPermission`. Coverage describes declared ranges. A passing integrity check can coexist with later edits, including a replacement page. A limited [permission check](ARCHITECTURE.md#modification-permission-prototype) compares simple text fills and selected page edits with signed restrictions. When available, `changes` lists object edits by update. Selected page edits can violate signed restrictions even in encrypted files. Encrypted form fills remain unresolved. See [revision limits](ARCHITECTURE.md#initial-revision-analysis).

## Offline trust store

See the [public Gazette compatibility observations](ROADMAP.md#public-gazette-compatibility-observations) for tested Indian certificate paths and remaining limits. The engine uses the bundled [CCA India 2022 root](resources/trust-store/README.md) by default. Pass `{ trustStore: null }` for embedded certificates only, or supply a versioned `TrustStore` to replace the bundle for one verification. Use only application-controlled roots. Each entry takes an ID, DER certificate bytes and an uppercase colon-separated SHA-256 fingerprint.

`signature.trustStore` reports whether the store loaded. A chain with status `anchor-found` reached an exact configured root. Inspect `signature.chain.anchor` for the ID and fingerprint. Missing intermediates can still prevent a match.

## Certificate trust

`signature.trust` applies to the selected certificate path at the device time in `evaluatedAt`. Each `trustIssues` entry has a reason code and, where applicable, a zero-based certificate index starting at the signer.

| Result | Meaning |
| --- | --- |
| `trusted` | The path reached a configured anchor and passed the supported time and usage checks. |
| `untrusted` | A required path check failed, such as expiry or an unconfigured self-signed endpoint. |
| `indeterminate` | No failure was established and a required check remains unresolved. |

Trust is relative to the configured store and the [limited path policy](ARCHITECTURE.md#current-time-certificate-path-validation). Revocation remains unknown without sufficient verified evidence. The engine cannot establish the exact signing time or full PDF conformance. The default root still awaits out-of-band confirmation.

## Project references

- [Requirements and standards](SRS.md)
- [Architecture, PDF.js limitations and supported CMS profile](ARCHITECTURE.md)
- [Milestones and Android test results](ROADMAP.md)
- [Contributor and agent instructions](AGENTS.md)

Package versions stay synchronized during early development. The first working release target is v0.1.0 and the stable target is v1.0.0. The project licence is pending dependency review.
