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

### Verification decisions

After inspection the engine applies the [SRS result rules](SRS.md#result-interpretation) to each signature independently. The decision functions accept only the check outcomes. They do not parse PDF input, read the clock or choose trust anchors.

| Failure code | Meaning under the current verification policy |
| --- | --- |
| `certificate-binding-mismatch` | The CAdES reference conflicts with the selected signer certificate. This alone cannot establish that PDF bytes changed. |
| `integrity-failed` | The detached signature or signed digest failed verification. |
| `certificate-untrusted` | The selected path check found a conclusive failure. See `trustIssues`. |
| `certificate-revoked` | Fresh verified evidence identifies a revoked certificate in the path. See `revocationChecks`. |
| `modification-prohibited` | An observed edit violates a supported signed restriction. |

Any failure makes that signature invalid. The engine records every failure and retains the unresolved checks alongside them. Unsupported extraction suppresses the redundant unsupported integrity code. Partial coverage and uncertain permissions remain unresolved. An unsigned timestamp attribute can fail independently of the outer signature. The timestamp code distinguishes absent or unresolved tokens from trusted tokens. A trusted timestamp still leaves the exact signing instant unknown. Warnings describe time evidence separately from required checks.

Version 0.0.9 defaults to `current-time`. It requires passed integrity, trusted path, complete good revocation, confirmed field binding, current coverage and no unresolved or prohibited change. A missing timestamp warns that no trusted signing time exists. The separate `historical` decision requires a trusted RFC 3161 token bound to an intact signature and uses the path and revocation evidence at that instant under the supplied anchors. A PDF date or CMS signingTime never selects that instant. `evaluatedAt` retains the current clock snapshot and `policyTime` identifies the selected evaluation instant, or null when unavailable. The reserved `long-term` policy cannot pass. Neither policy establishes subscriber authorization, historical trust-store membership or PAdES-LT/LTA.

For a positive verdict, the bounded classic reader must independently reproduce the complete xref table and footer and resolve the catalog, AcroForm, unique merged widget, flat page tree, field value and exact ByteRange and Contents token. See [ISO 32000 clause 12 corrections](https://pdf-issues.pdfa.org/32000-2-2020/clause12.html). The 512 KiB limit, nested fields, additional annotations, multiple signatures, transform references, later revisions, hybrid or stream xrefs and structural ambiguity can leave binding unconfirmed. Existing incremental and permission checks can still identify failures. This gate does not prove rendering safety or comprehensive discovery.

For inspected documents, any invalid signature makes the document decision invalid. Otherwise unsupported cryptographic profiles or policies yield unsupported. Any remaining unresolved requirement yields indeterminate. A nonempty set of passing decisions yields valid. The two zero-based index lists point to the original signature results in discovery order. An invalid signature can also have unresolved checks. The document decision does not establish that other signatures failed or that the entire document was altered. Opening errors, incomplete discovery and empty discovery return their existing statuses without a document decision.

### Signature discovery prototype

Run `corepack pnpm phone` to build and serve the test page on this device at `http://127.0.0.1:4173/`. Leave the file picker empty and try a blank password, a wrong password and then `synthetic`. The original sample should pass signed-byte integrity. Switch to the tampered copy and enter the same password to see integrity fail. Both samples have one signature with 4096 bytes of padded contents. Use only test files. The preview serves built assets on loopback. The page has no upload endpoint and blocks outbound connections via its content security policy.

In Node, PDF.js 6.5.438 returned the expected ranges from `getSignatures()` for the signed AES-128 fixture. Its `getSignatureData()` PKCS#7 bytes differed from the raw signature slot. The adapter therefore reads the gap from the unchanged input. It supports two nonempty ranges beginning at zero with a single contiguous hex string immediately following a literal `/Contents` key. It retains padding. This local syntax check cannot establish that the gap belongs to the correct signature dictionary. PDF.js can omit malformed fields. Empty discovery stays inconclusive.

The prototype limits input to 10 MiB in the page and engine, candidate count to 32 after discovery and each decoded slot to 256 KiB. The engine reserves each slot against a 4 MiB per-document allocation budget before decoding. Malformed hex still consumes that budget. Discovered fields sharing the same opening byte of a signature slot are all unsupported (`extractionIssue` is `shared-contents`). The engine cannot establish which field owns that value. It preserves the discovery order and checks other slots independently. The sum of all extracted signed spans must fit a 64 MiB per-document budget before any PDF signature is verified. This local work limit counts repeated bytes once per candidate, even if the same bytes occur in several revisions. Exceeding it returns `limit-exceeded` for the whole document. CMS parsing remains limited to 4096 nodes and 32 levels. When ASN1.js reports either limit, integrity remains indeterminate and `cmsLimit` identifies the cause. The diagnostic depends on the parser's error strings. Other errors remain indeterminate. These limits do not bound parser memory or execution time. The original sample opened and yielded the expected signature ranges in a phone browser. The Android browser results are recorded in the [roadmap](ROADMAP.md). General document compatibility remains unconfirmed.

### Initial revision analysis

The engine compares each extracted range endpoint with the original file length. It checks for a PDF header and a bounded `startxref` and `%%EOF` suffix at that endpoint, following [PDF 2.0 signature byte ranges](https://pdf-issues.pdfa.org/32000-2-2020/clause12.html#H12.8.1). PDF.js supplies a count of later cross-reference sections when available. Its signature ordering does not determine revision identity.

- `current-file` requires a plausible footer at the end of the file and zero later updates reported by the parser.
- `earlier-revision` requires a plausible signed footer, positive later update count and a final footer pointing into appended bytes.
- `partial` reports an uncovered suffix without confirmed incremental update evidence, including whitespace.
- `indeterminate` covers unsupported extraction, uncertain boundaries and missing evidence for current-file coverage.

These are structural observations on declared byte ranges. Footer checks are heuristic and cannot establish signature dictionary binding, validate the entire xref history or describe object changes. The engine does not infer permitted edits from an intact earlier signature. No coverage result can cause overall validity to pass.

### Modification permission prototype

PDF.js supplies update counts but does not expose the signed transform dictionaries through its public signature API. After integrity passes, a bounded reader checks a small subset of [DocMDP and FieldMDP](https://pdf-issues.pdfa.org/32000-2-2020/clause12.html#H12.8.2) across up to eight incremental updates totaling at most 1 MiB. It reads the original catalog, signature field and signature dictionary at the excluded contents span. The original byte range and subfilter must agree with discovery. Each update must link to the previous cross-reference table in file order. The latest catalog cannot loosen the signed restrictions.

The reader supports one initial signed revision, classic zero-generation objects, nested page trees and flat AcroForm fields. It skips stream payloads by direct length and compares their encoded bytes without decompression. Object streams, cross-reference streams and indirect stream lengths are unsupported. Each section is limited to 512 KiB, 512 dictionary objects, 8192 parsed values and 12 levels of nesting. The reader requires exact xref offsets and rejects duplicate keys. It supports only a restricted syntax including unescaped printable ASCII strings. This is a conservative prototype for synthetic cases.

The optional `changes` list reports object references, one-based update numbers and categories relative to the signed page tree. It records each supported transition even when a subsequent edit restores an earlier object. Categories describe structural differences and cannot establish visual changes. Missing results indicate unavailable comparison evidence.

- For encrypted files, the encryption reference and original file identifier must remain stable. The reader can detect direct numeric page changes and replaced content references under signed DocMDP rules. It never grants permission from encrypted updates. Ciphertext differences alone cannot prove a change to the plaintext.
- A simple unencrypted text value fill can be permitted under DocMDP levels 2 or 3 when every edit is recognized. Level 1 prohibits that fill. FieldMDP All, Include and Exclude locks can prohibit an otherwise allowed fill.
- Selected direct page changes such as rotation and page box changes are prohibited under recognized certification rules. Prohibited edits make overall validity invalid even when the earlier signed bytes and certificate path pass.
- Unsupported histories and unclassified changes remain indeterminate. Encrypted field analysis, decoded stream and appearance comparisons, nested fields, general annotation rules, later signing permissions and DSS or timestamp exceptions are pending. Permission applies only to the selected signature and never establishes overall validity.

### Offline revocation prototype

For the document signer path, the engine reads up to eight entries from the detached CMS SignedData revocation set and eight from the PDF Document Security Store (DSS). It uses no network, supplied URLs or external responders. It checks evidence at the evaluation instant only after the path passes independent trust checks. The root is excluded. Certificate index zero identifies the signer.

Optional `issuerCrls` are untrusted evidence for the document signer path at the selected time. The engine snapshots them before the first await and reuses the bounded Adobe archive CRL reader for direct issuer lists. The per-call budget is eight lists, 512 KiB per list and 1 MiB in total. Exceeding a budget stops inspection with `limit-exceeded`. Local lists permit 16,384 entries each. Adobe archives retain the 8,192 entry limit. A malformed or unverifiable local list blocks a good aggregate. A verified revocation still takes precedence. The result identifies these observations as `local`. No list can add trust anchors or supply evidence to timestamp authority checks. Lists issued after the historical instant cannot establish status at that instant.

- [RFC 5940](https://www.rfc-editor.org/rfc/rfc5940.html#section-3) OCSP responses must contain one [RFC 6960](https://www.rfc-editor.org/rfc/rfc6960.html#section-3.2) basic response identified by name, signed by the issuer or a supported delegate. The CertID must match the serial, issuer name and public key using a supported SHA-2 digest. The engine checks production time and rejects extensions in this profile.
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html#section-5) direct complete v2 CRLs must have a CRL number and authority key identifier matching the issuer's subject key identifier. Other CRL extensions, delta and indirect lists are unsupported. Only the bounded archive and local readers support selected entry extensions.
- Both require an authorized signature and appropriate key usage when present. The engine requires a current update interval with an explicit next update. OCSP and default CRL ages are capped at seven days. The [issuer profiles](resources/trust-store/README.md#optional-offline-revocation-lists) independently bound the signed window, issuance cadence and local maximum age. Only issuance cadence permits five minutes of clock uncertainty. For authenticated direct CRLs, match optional AKI issuer and serial together. Reject restricted-reason, relative or indirect distribution points. A full unpartitioned direct list covers its issuer irrespective of retrieval URL. The engine compares numbers and signed TBS digests within that issuer across local, CMS, Adobe and DSS origins. Inconsistent numbering blocks good status. A later expired list cannot revive an older fresh one. Origins are diagnostic and confer no authority. Missing deadlines are treated as stale. A good observation must postdate or coincide with the certificate's validity start.
- A fresh verified revocation overrides good observations and makes overall validity invalid. A good aggregate requires fresh affirmative coverage for every non-root certificate. Otherwise revocation stays unknown. Per-entry checks identify missing matches, stale responses and signature failures. A good result cannot establish overall validity or prove that a newer response does not exist.

The [PAdES DSS](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.01_60/en_31914201v010301p.pdf#page=14) reader resolves the latest catalog and global OCSPs and CRLs arrays in the bounded classic history. It accepts unencrypted, unfiltered, direct-length streams up to 128 KiB each. PDF certificates cannot add trust anchors. The reader reports absent, extracted, partial or unsupported separately from the cryptographic result. A partial extraction can still reveal revocation but cannot yield a good aggregate. Unsupported PDF layouts leave CMS checks available. A DSS update receives no automatic modification permission.

[Delegated OCSP](https://www.rfc-editor.org/rfc/rfc6960.html#section-4.2.2.2) requires one matching embedded responder certificate signed directly by the target issuer. The engine checks its issuer signature, non-CA role, explicit OCSP signing purpose, key usage and validity at production and inspection. This profile requires a noncritical OCSP no-check extension containing DER NULL. Otherwise the responder's own revocation status cannot be resolved offline.

Encrypted and filtered DSS streams, VRI-specific lookups, mixed Adobe OCSP and CRL archives, responder key hashes, SHA-1 CertIDs, archival proof renewal and full long-term validation remain unsupported. The CMS parser must first be able to decode the outer container. Malformed outer structures can prevent inspection.

### Signature timestamp prototype

The engine checks one [RFC 3161 signature timestamp](https://www.rfc-editor.org/rfc/rfc3161.html#appendix-A) in CMS unsigned attributes. PKI.js verifies the token imprint against the outer signature value and verifies the token signature. The engine checks the signed content type, digest profile and [SigningCertificateV2](https://www.rfc-editor.org/rfc/rfc5816.html) binding using the [shared ESS certificate check](#detached-cades-certificate-binding).

Only primitive encapsulated content and the five mandatory TSTInfo fields with whole-second UTC time are supported. Future claims are withheld against the device clock. Multiple tokens, optional TSTInfo fields, legacy certificate bindings and standalone PDF document timestamps are outside this profile.

The TSA leaf must have a critical extended key usage restricted to time stamping. The engine never automatically reuses document roots. Applications supply a separate `timestampTrustStore` and an explicit `timestampPolicyOids` allowlist. No policy or timestamp authority is accepted by default.

As a conservative local policy, the engine requires trusted TSA paths and good revocation status both at token issuance and at the current device-clock instant. It checks the token's CMS revocation set and supported PDF DSS evidence separately at each instant. A revoked authority fails the token. Missing evidence, an unapproved policy or an authority that has since expired cannot establish a trusted token. The additional current check limits reliance on backdated claims. This profile cannot establish long-term validity after TSA expiry.

### Historical signer checks

The engine ignores PDF dates and [signer-asserted CMS signingTime](https://www.rfc-editor.org/rfc/rfc5652.html#section-11.3) as independent time evidence. A trusted [RFC 3161 token](https://www.rfc-editor.org/rfc/rfc3161.html#appendix-A) establishes an upper bound on signature creation. Only when PDF integrity also passes does the engine evaluate the same signer path at the token instant. It rechecks signer revocation from supported document CMS, Adobe and DSS evidence using the same freshness rules at that instant. Evidence issued later cannot establish a good result for an earlier instant under this policy.

The optional `atTimestamp` result uses today's configured anchors. It cannot reconstruct historical trust-store membership, establish the exact signing instant or replace current findings. A signer expired today remains invalid under the existing current-time policy even if its earlier path was trusted. No token alone establishes document validity.

### Large signed revocation archives

A large Adobe revocation archive (OID `1.2.840.113583.1.1.8`) may contain thousands of CRL entries. The engine uses archived CRLs only after verifying the outer CMS signature and establishing a trusted document path. It reports `adobeRevocation` as `unchecked` until it attempts archive checks. An `evaluated` result records the attempt. Inspect `revocationChecks` for per-certificate results with origin `adobe`. Independently authenticated revocations still take precedence.

For definite-length, single-signer CMS with up to 32 signed attributes, a bounded framing pass follows the signed-attribute path. It only selects a single CRL-only archive containing one to eight CRL envelopes. Other layouts use the ordinary parser limits. For archives of at least 16 KiB, a temporary primitive tag on a private parsing copy keeps ASN1.js from expanding the archive value. The original tag is restored before PKI.js reads the signed bytes. The engine compares the library's signature input byte for byte with the original signed attributes, allowing only the [RFC 5652 section 5.4](https://www.rfc-editor.org/rfc/rfc5652.html#section-5.4) SET OF tag substitution. A mismatch leaves integrity indeterminate. This depends on ASN1.js retaining the original views and PKI.js preserving the encoded attributes. Regression tests exercise both conditions.

The engine retains views of the original CRL bytes. It decodes up to 16 KiB of metadata separately from the entry list. PKI.js verifies the issuer signature over the exact original [TBSCertList](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.1.1.3), including all entries. Only matching, authenticated, current direct v2 lists proceed to serial lookup. The reader processes one DER entry at a time, up to 8192 entries per list and 256 bytes per entry. The bounded reader accepts only non-critical reasonCode and invalidityDate entry extensions under [RFC 5280 §5.3](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.3). Duplicate extensions, unknown reasons and removeFromCRL are unsupported. A partial scan cannot prove absence. Fresh evidence for every non-root certificate is required for a good path result. No archive data can supply a trust anchor. See [Gazette measurements](ROADMAP.md#public-gazette-compatibility-observations).

### CMS integrity prototype

ASN1.js decodes one CMS object with zero padding. PKI.js uses Web Crypto to check the concatenated original spans. The supported subfilters are `adbe.pkcs7.detached` and a subset of `ETSI.CAdES.detached`, each with one supported signer and a unique embedded certificate matching issuer and serial. Embedded payloads are rejected to prevent substitution of the signed PDF bytes. Tests cover direct signatures and CMS signed attributes. The engine returns the signer certificate and treats its name as untrusted.

A cryptographic mismatch fails integrity. Unsupported profiles and inconclusive parsing or crypto errors cannot pass. A pass applies only to the declared spans. It cannot establish signature dictionary binding, PDF coverage, trust, time validity, revocation or permitted revisions. The path validator evaluates certificate trust separately. The local harness creates a dedicated module worker for each inspection. Its opt-in `@sigpdf/engine/worker` entry loads the local PDF.js handler in the same worker. The worker reads the selected file after a size check, assembles any sample trust store and runs the entire verification pipeline. Built-in synthetic samples return structured results. For a selected file the worker returns a diagnostic string assembled from fixed labels and signature numbers, or a generic failure state. It omits certificate identities, document strings, byte offsets and dates. Clipboard access requires a user action.

The page terminates the worker on completion, failure, cancellation, page exit or a 30-second timer. Browser scheduling can delay the timer. This isolates synchronous parsing from page interactions without imposing a hard memory ceiling. Direct engine callers remain responsible for scheduling and cancellation.

### Detached CAdES certificate binding

For `ETSI.CAdES.detached`, require signed content-type, message-digest and one SigningCertificateV2 attribute. This implements a subset of the signing certificate protection described in [ETSI EN 319 142-1](https://www.etsi.org/deliver/etsi_en/319100_319199/31914201/01.03.01_60/en_31914201v010301p.pdf#page=25). A reference in unsigned attributes cannot satisfy this requirement.

The [RFC 5035](https://www.rfc-editor.org/rfc/rfc5035.html#section-4) check hashes the exact embedded certificate encoding using the default SHA-256 or a supported explicit SHA-2 identifier, independently of the CMS digest. It accepts one ESSCertIDv2. Optional issuerSerial requires one directoryName matching the encoded issuer and an equal serial number. Duplicate attributes, legacy SHA-1 references, additional certificate references, policy lists and other name forms are outside this profile.

A reference mismatch fails the integrity profile before signing-key verification. A matching reference still requires the ordinary CMS signature and PDF digest checks. Missing or unsupported references cannot pass. `certificateBinding` describes the reference check alone. No PAdES conformance level is assigned. Full PDF dictionary validation, policy handling and third-party interoperability tests remain open.

### Signature algorithms

The CMS verifier, issuer link builder and root loader share an algorithm allowlist. PKI.js and Web Crypto perform cryptographic operations. The verifier checks the signer digest, the CMS digest set, the signed digest length and the signature algorithm for consistency. Certificate links require matching inner and outer signature identifiers. Each link uses its own issuer key and algorithm.

| Scheme | Supported parameters |
| --- | --- |
| RSA PKCS#1 v1.5 | SHA-256, SHA-384 or SHA-512. Generic rsaEncryption as a signature OID requires a separate CMS digest. |
| RSA-PSS | SHA-256, SHA-384 or SHA-512, MGF1 with the same hash, salt length equal to the digest size and trailer field 1. Requires an rsaEncryption public key. |
| ECDSA | Named P-256, P-384 and P-521 keys, SHA-256, SHA-384 or SHA-512, and a DER pair of positive integers. Tests use the corresponding 256, 384 and 512 hash sizes respectively. |

SHA-1, restricted PSS public keys, other curves and unrecognized parameter combinations remain unsupported. The PDF subfilter and single-signer limits still apply. The prototype’s third fixture has a synthetic ECDSA trust store selected only for its built-in bytes. It never changes the default engine configuration.

References include [SHA-2 in CMS](https://www.rfc-editor.org/rfc/rfc5754.html), [RSA-PSS parameters](https://www.rfc-editor.org/rfc/rfc4055.html#section-3.1), [RSA-PSS in CMS](https://www.rfc-editor.org/rfc/rfc4056.html) and [ECDSA identifiers](https://www.rfc-editor.org/rfc/rfc5758.html#section-3.2).

### Signer certificate inspection

For the supported CMS profile, the engine matches a unique X.509 certificate by issuer and serial. It uses the corresponding original ASN.1 certificate bytes in the CMS certificate set for the public `certificate` field and SHA-256 fingerprint. This relies on PKI.js preserving certificate order. The fingerprint is null if the digest is unavailable.

The engine reads [RFC 5280 certificate fields](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.1.2) through the [PKI.js Certificate API](https://pkijs.org/docs/api/classes/Certificate/). Subject and issuer attributes are ordered lists with repeated OIDs preserved and null for non-text values. Flattening loses multi-valued RDN boundaries, so these fields are for inspection only. Serial numbers are hexadecimal to avoid numeric precision loss. UTC dates describe the stated validity period. Path validation uses device time. Identity checks remain pending. Offline revocation is evaluated separately. Untrusted certificate data can accompany a failed signature.

### Embedded certificate chain building

The engine constructs a candidate path from the CMS signer toward its issuers. This step follows the separation between [path building](https://www.rfc-editor.org/rfc/rfc4158.html#section-5) and [path validation](https://www.rfc-editor.org/rfc/rfc5280.html#section-6). It considers embedded X.509 certificates and the configured local anchors without network retrieval.

The engine matches the child's encoded issuer name to each candidate's encoded subject name. It uses PKI.js to verify the child's certificate signature with each matching key. A name match alone cannot extend the path. This prototype requires exact name encodings and a supported certificate signature and issuer key combination. Equivalent names in different encodings may be missed. The engine does not yet use key identifiers or explore alternate paths.

The chain retains the unambiguous prefix in signer-first order. The engine returns a stopping reason separately from signed-byte integrity.

| Status | Meaning |
| --- | --- |
| `not-built` | No supported signer was available for path building. |
| `anchor-found` | The path reached an exact configured certificate. Policy checks follow. |
| `self-signed-end` | The final certificate verified its own signature. It remains untrusted. |
| `issuer-missing` | No candidate subject matched the current issuer. |
| `signature-mismatch` | Matching candidates were checked and none verified this link. |
| `ambiguous` | Multiple distinct candidates verified the link. |
| `cycle` | The next certificate already occurs earlier in the path. |
| `unsupported` or `indeterminate` | An unsupported algorithm or unresolved check prevented a unique choice. |
| `limit-exceeded` | Traversal would exceed 16 embedded certificates, eight path entries or 32 verification attempts per CMS. |

Identical issuer encodings are deduplicated after unique signer selection. The engine counts raw certificate choices in both document and timestamp CMS before PKI.js constructs the certificate collection. More than 16 choices produce an indeterminate document signature with `cmsLimit` set to `certificate-count` or an unsupported timestamp. Traversal limits apply separately. The builder makes no CA authorization, key usage, validity period, policy or revocation decision. A separate validator applies the supported certificate policy. A path may be inspectable even if the PDF signature fails.

### Local trust store

The engine uses a [versioned offline bundle](resources/trust-store/README.md). The application supplies the trust inputs independently of the document, following [RFC 5280 section 6.1.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.1). The default store is loaded once. A custom store replaces it for one call and is copied before asynchronous work. Explicit null disables anchor lookup. Only public certificate bytes and their pins are bundled.

The initial profile accepts up to 16 distinct self-signed CA certificates up to 16 KiB each. Loading verifies DER boundaries, SHA-256 pins, CA basic constraints, certificate signing usage when present and self-signatures. If any entry fails, the whole store is unavailable. Embedded chain building and signed-byte checks continue independently. No partial or default fallback occurs for broken custom configuration.

Exact certificate bytes identify an anchor. The store can supply an omitted root after verifying the preceding certificate link. Chain building stops at that root. A matching subject alone never identifies an anchor. The store does not supply missing intermediates. Results expose the store state and matching anchor separately from trust and overall validity.

### Current-time certificate path validation

SigPDF 0.0.2 checks the exact signer-first path produced by the bounded builder. PKI.js verifies the certificate signatures during traversal. The validator rechecks the endpoint against the loaded anchor ID, SHA-256 pin and DER bytes. It decodes the selected certificates as DER before applying policy. A document cannot nominate a trusted root.

The initial policy covers part of [RFC 5280 path processing](https://www.rfc-editor.org/rfc/rfc5280.html#section-6). It checks all certificates at one device-clock instant per PDF, including the endpoints of the validity intervals. As local policy, it applies expiry and constraint checks to the anchor certificate too. The device clock is not trusted signing-time evidence. An expiry result describes the current check only.

- The signer must be an end entity. Each issuer must have CA basic constraints. Path-length limits count only non-self-issued intermediate CAs below the constrained certificate.
- When key usage is present the signer needs digitalSignature or contentCommitment and cannot have keyCertSign. Issuers need keyCertSign. When extended key usage is present, the default document profile accepts [documentSigning](https://www.rfc-editor.org/rfc/rfc9336.html#section-4) or anyExtendedKeyUsage.
- For a document signer whose path reaches the pinned CCA India 2022 certificate, a noncritical EKU can also specify Microsoft Document Signing (`1.3.6.1.4.1.311.10.3.12`) or Adobe Certified Document Signing (`1.2.840.113583.1.1.5`). The [CCA interoperability guidelines](https://www.cca.gov.in/sites/files/pdf/guidelines/CCA-IOG.pdf#page=37) identify these purposes. This local compatibility rule applies to the leaf only. Issuer names, store IDs, email protection and client authentication cannot activate it. It never applies to timestamp or OCSP certificates. [RFC 5280 key usage checks](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.12) remain independent. This does not implement CCA policy OID processing or establish the signer's authority to issue a particular document.
- Duplicate extensions and malformed supported fields fail the profile. Unsupported critical extensions and unimplemented name or policy constraints prevent a trusted result. Complete policy processing, alternative path search, revocation and timestamp validation remain outside this profile.
- A conclusive failure takes precedence over unresolved checks. An unconfigured self-signed endpoint is untrusted with a loaded store. Missing issuers, ambiguous candidates and unavailable stores leave trust indeterminate absent an independent failure.

The API reports trust separately from CMS integrity. A tampered document may carry a trusted certificate path. See [verification decisions](#verification-decisions) for the combined result. The bundled root is a development pin with outstanding out-of-band confirmation.

## Deployment

GitHub Actions is planned for CI. The web app should build to self-hostable static files. Cloudflare Pages is a proposed hosting option.

## Decisions to validate

- Confirm the PDF adapter exposes encrypted signatures, original byte ranges and revision information. Record missing capabilities and affected result states.
- Evaluate encrypted input handling and derivative labelling before adopting an export library.
- Document trust anchor sources, fingerprints and versions before enabling trust decisions. Embedded certificates alone cannot establish trust.

### Indian document verification policy (0.0.6)

Keep current path trust, revocation and historical evidence separate. Missing status remains unknown. A missing timestamp leaves signing time unresolved. A [CMS signing time](https://www.rfc-editor.org/rfc/rfc5652.html#section-11.3) is a claim. A [trusted timestamp](https://www.rfc-editor.org/rfc/rfc3161.html) can bound when the signature existed. Neither alone authorizes an overall green tick. No Aadhaar-specific exceptions apply.

On 2026-12-18 the [CCA India 2022 CRL](https://cca.gov.in/root_certificate.html) dated December 9 verified under the pinned root. The Capricorn CA 2022 check returned stale under the local seven-day cap despite a January 15, 2027 next update. This public CA test was independent of the private PDF. A root list covers direct issuances only.

Local issuer CRLs use the same scope, signature and freshness checks as archived lists. Review issuer publication intervals before changing the cap. Preserve historical evidence separately following [CCA guidance](https://cca.gov.in/signature_verification.html). Online checks remain disabled. Future [OCSP requests](https://www.rfc-editor.org/rfc/rfc6960.html#section-4.1.1) require explicit consent because they disclose issuer hashes and a certificate serial number.
