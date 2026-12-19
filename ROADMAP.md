# SigPDF roadmap

Implement one milestone at a time. Requirement IDs refer to the [SRS](SRS.md). The [architecture](ARCHITECTURE.md) lists provisional technology choices.

## 1. Browser proof of concept (FR-01–03)

- Open a synthetic signed and encrypted PDF representative of the intended e-Aadhaar workflow. Demonstrate missing, incorrect and correct password handling.
- Extract signature byte ranges, CMS data and available certificates. Verify CMS integrity against the original bytes in a browser and detect a change to signed content.
- Record parser limitations and any untested compatibility assumptions. Report integrity separately from overall validity.

### Evidence and remaining scope

The user tested both built-in AES-128 encrypted samples in an Android browser over loopback before the public API refactor. Each yielded one `adbe.pkcs7.detached` signature, range `[0 516 8710 804]` and 4096 bytes of padded contents.

| Sample | Signed-byte integrity | Trust | Overall validity |
| --- | --- | --- | --- |
| Original | Passed | Unchecked | Indeterminate |
| Modified page width | Failed | Unchecked | Invalid |

In a subsequent 0.0.2 phone test, both original and modified samples had untrusted self-signed paths and invalid overall results. Integrity still passed for the original and failed for the modified copy. Node tests cover missing and incorrect passwords. Those two browser results were not reported. The synthetic certificate is self-signed. Compatibility with issued documents, other profiles, complete signature discovery and revision analysis remains unproven. See [adapter limitations](ARCHITECTURE.md#signature-discovery-prototype). No release has been tagged.

## 2. Core engine (FR-04–07)

- Validate chains against explicit trust anchors, including documented Indian CCA roots. Evaluate certificate validity and signing-time evidence.
- Assess coverage, revisions and possible prohibited changes. Expose structured results for each signature and the document.
- Test that unsupported or incomplete checks are explicit and that missing offline revocation evidence remains unknown.

**Progress.** Signer inspection and embedded candidate path building are implemented for the [supported RSA and ECDSA profiles](ARCHITECTURE.md#signature-algorithms). Node tests exercise synthetic three-certificate paths through the PDF API. The [first offline store](resources/trust-store/README.md) supports explicit anchor lookup. Version 0.0.2 adds [current-time path checks](ARCHITECTURE.md#current-time-certificate-path-validation) and structured reasons. Initial revision analysis distinguishes later incremental updates and uncovered tails per signature. A bounded permission prototype checks simple form fills and selected page edits. The engine compares up to eight classic updates and detects selected restricted page edits in encrypted samples. A limited RFC 3161 profile checks signature timestamps and independently configured authority paths. The [offline revocation prototype](ARCHITECTURE.md#offline-revocation-prototype) checks CMS and selected PDF DSS evidence for the document path, including direct issuer responses and a restricted delegated OCSP profile. [Verification decisions](ARCHITECTURE.md#verification-decisions) preserve per-signature failures and unresolved checks with a document summary. Encrypted synthetic PDFs exercise [detached CAdES binding](ARCHITECTURE.md#detached-cades-certificate-binding) with RSA and ECDSA. Independent PAdES samples remain untested. Synthetic tests cover [historical signer checks](ARCHITECTURE.md#historical-signer-checks) under explicit timestamp policies with authority revocation evidence. Broader object comparison, encrypted field checks, real TSA interoperability, additional revocation sources and production trust review remain pending.

### Android browser results for 0.0.3

The user observed all three expected results on Android over loopback. Only the ECDSA fixture received a sample-specific root.

| Sample | Algorithm | Integrity | Path trust | Overall validity |
| --- | --- | --- | --- | --- |
| Trusted test chain | ECDSA SHA-384 | Passed | Trusted | Indeterminate |
| Original | RSA PKCS#1 v1.5 SHA-256 | Passed | Untrusted | Invalid |
| Tampered | RSA PKCS#1 v1.5 SHA-256 | Failed | Untrusted | Invalid |

These runs used synthetic certificates. They do not establish compatibility with issued documents or browser support for every tested Node algorithm.

### Public Gazette compatibility observations

On 2026-12-18, Node 24 inspected three public Gazette of India PDFs in memory using the development bundle. Fetch was blocked during verification. No PDFs were retained as fixtures. These are observations for the retrieved bytes and device date only.

| Public document | SHA-256 of PDF | Result |
| --- | --- | --- |
| [2025/267054](https://egazette.gov.in/WriteReadData/2025/267054.pdf) | `571c115058581a42227e5552e772b976ffcba66a4c7a999f6b9d87cdac175408` | Integrity passed, path trusted, validity indeterminate |
| [2026/271167](https://egazette.gov.in/WriteReadData/2026/271167.pdf) | `cff468b690eb5a1df02598e5347b69e14efbc5339a4746cb54c5385f2a3b8261` | Integrity passed, path trusted, validity indeterminate |
| [2026/270230](https://egazette.gov.in/WriteReadData/2026/270230.pdf) | `1d7e6985d7ee6e6d998dba27f655d694b88468b3e96a1ad3b404fa990d587fdf` | Integrity passed, path trusted, archived CRLs stale, validity indeterminate |

The first two used RSA PKCS#1 v1.5 with SHA-256 and the same SignX hierarchy ending at CCA India 2022. Neither had a supported signature timestamp or confirmed revocation status. Changing one signed header byte in each copy caused integrity failure. The third originally exceeded the 4096-node CMS limit. With [bounded archive parsing](ARCHITECTURE.md#large-signed-revocation-archives), it passed integrity and path checks through the same hierarchy. With the subsequent archive verifier, the three archived CRLs each matched a different path issuer and passed issuer signature checks. All were stale at inspection time. Revocation remains unknown and the timestamp absent. Separate edits to the signed PDF header and to the archive both failed integrity.

A single Node 24.24.0 Android arm64 comparison on the third file used the same 230,935-byte slot and requested garbage collection before each decode. The bounded decoder ran first and increased heap usage by 4.9 MiB over 16 ms. A diagnostic ASN1.js decode with a 65,536-node ceiling increased heap usage by 76 MiB over 313 ms. These are immediate heap deltas for CMS decoding alone. Peak memory, browser performance and other inputs remain unmeasured. The production node limit stays at 4096.

Other issuers, personal documents and phone behavior remain untested in this exercise. Automated tests use synthetic chains and a test-only substitute pin.

### Independent integrity comparison (0.0.5)

On 2026-12-18, Node 24 inspected the three Gazette files above and eleven [pyHanko test PDFs at a fixed revision](https://github.com/MatthiasValvekens/pyHanko/tree/ea89c625322a49b8f6a16f5f57f036bf636447c4/internal/common-test-utils/src/pyhanko_testing_commons/test_data/data/pdf). The Gazette server's TLS chain failed local validation. Only downloads matching the three previously recorded SHA-256 hashes were processed. Downloads were separate from verification, with fetch blocked during inspection. No PDFs were saved.

For an independent check, a local script read literal four-integer byte ranges and contiguous hex gaps directly from the original bytes. It passed the detached CMS and concatenated spans to [OpenSSL CMS_verify](https://docs.openssl.org/3.5/man3/CMS_verify/) with `CMS_BINARY` and `CMS_NO_SIGNER_CERT_VERIFY`. This cross-check covers cryptographic integrity only. Certificate paths, timestamps, revision semantics and PDF field discovery need separate evidence.

| Public inputs | Observations |
| --- | --- |
| Three Gazette files | Both checks passed all three originals. SigPDF reported trusted paths, unknown revocation, absent timestamps and indeterminate validity. |
| `minimal-signed-twice-both-created`, `minimal-signed-twice-no-sig-type`, `minimal-two-fields-signed-twice` | Both checks passed all six signatures. Replacing a space with a tab in the second byte range declaration broke only the later signature in each PDF. |
| `sig-no-signed-attrs`, `certified-with-indirect-refs-in-dir`, `coverage-anomalies/tail-uncovered` | Both checks passed the three signatures. Changing the last byte outside the declared spans in the tail fixture preserved integrity. SigPDF kept coverage indeterminate. |
| `pades-with-old-style-signing-cert-attr` | OpenSSL passed the original CMS and rejected the changed copy. SigPDF reported unsupported integrity for both under its restricted CAdES profile. |
| Other `coverage-anomalies` inputs | SigPDF returned indeterminate integrity for `base`, unsupported for `signature-gap-too-big` and `weird-byterange`, and inconclusive `none-detected` for `one-byterange`. The independent check produced no usable verdict on these four. |

Changing the PDF version digit at offset 7 in a copy of each file caused all 12 signatures with comparable verdicts to fail in both implementations. The five other signatures or fields are excluded from that count. No overall validity claim follows from this comparison.

### Android e-Aadhaar observation (0.0.6)

One privately tested e-Aadhaar opened on Android. Its detached RSA SHA-256 signature passed integrity and path trust with current-file coverage and no later bytes. Revocation evidence was missing and the signature timestamp absent. Validity remained indeterminate. The sanitized report cannot establish UIDAI identity or compatibility across issuers. No personal file or identifiers were collected. e-PAN remains untested.

### Offline issuer list check (0.0.7)

On 2026-12-18 the [four-list snapshot](resources/trust-store/README.md#optional-offline-revocation-lists) was checked against the hash-pinned Gazette 2025/267054 with fetch blocked during verification. Integrity and path trust passed. SignX CA and CCA India lists were stale for the intermediate certificates and no list covered the signer. Revocation stayed unknown and overall validity remained indeterminate. Testing the refreshed harness on Android with a privately held document remains pending.

### Indian issuer discovery (0.0.8)

On 2026-12-19, all three previously hash-pinned Gazette files were rechecked in memory with fetch disabled during verification. The trusted paths identified SignX Organization, SignX CA and CCA India 2022 by fingerprint. The 328,854-byte SignX list (8,507 entries) established good signer status. The two CA checks were stale. Revocation remained unknown for each path and validity remained indeterminate. Single Node runs took 2.2 to 3.2 seconds per PDF. These observations exclude network retrieval and browser startup.

The [seven-list snapshot](resources/trust-store/README.md#optional-offline-revocation-lists) includes the (n)Code CA and its DSC sub-CA. Public certificate signatures were checked up to the pinned Indian root. The subsequent device check is summarized below.

### Verification policy (0.0.9)

The 0.0.9 Android e-Aadhaar retest reproduced the public issuer observations for the (n)Code chain under CCA India 2022. Integrity, path trust and certificate validity passed. The signer and first CA had good revocation evidence. Two checks kept current-time validity indeterminate. The CCA list for the second CA was publication-overdue, and the PDF exceeded the 512 KiB field-binding limit. The absent timestamp produced a warning. UIDAI authorization remains unconfirmed.

Replaying the same three hash-pinned Gazette PDFs with networking disabled during verification left each indeterminate. The bounded field check could not confirm these structures and two CA lists missed freshness requirements. Extend the structural subset using independently checked synthetic examples before expanding positive coverage.

## 3. Reliability (FR-01–07)

**First hardening pass (0.0.4).** Synthetic regression tests cover truncated encrypted inputs, shared signature slots, malformed ranges, conflicting CMS attributes, embedded content and certificate and hashing budgets. These checks run after PDF.js opens the file. The local harness now runs each inspection in a disposable worker with cancellation and timeout handling. Broader fuzzing, independent samples and peak memory measurements remain open.

**Hardening in 0.0.5.** Deterministic mutations cover both signed spans, range endpoints and CMS headers. Boundary tests cover classic revision nesting, token counts and malformed slot allocations. The Node smoke test runs the built worker on a 10 MiB synthetic PDF and tests cancellation and simulated timeout after reading the file. A fresh worker verifies the original sample after each interruption. Phone interruption testing remains open.

**Android browser check.** The three encrypted samples produced the expected integrity, trust and overall decisions. In run order, the original RSA took 745 ms, the changed RSA 254 ms and the trusted ECDSA 234 ms. Longest observed frame gaps were 21, 20 and 20 ms respectively. Each measurement includes worker startup. One run per sample cannot isolate startup costs or establish performance across devices.

**Synthetic benchmark.** Node 24.24.0 on Android arm64, seven runs per case after one warm-up, with garbage collection requested before each run. Values are medians.

| Encrypted input | Verification (ms) | Heap change (MiB) | ArrayBuffer change (MiB) |
| --- | ---: | ---: | ---: |
| RSA | 16.8 | 5.82 | 0.05 |
| Tampered RSA | 15.9 | 5.66 | 0.05 |
| Trusted ECDSA | 23.9 | 2.13 | 0.03 |
| ECDSA with 4 MiB of padding | 60.2 | 14.32 | 0.00 |

Memory changes compare readings immediately before and after verification. Garbage collection can affect these numbers and peak memory remains unknown. Padding exercises larger signed spans with little additional PDF structure. These times exclude worker startup. Vite 8.4.4 built 3.94 kB of page JavaScript and a 2,227 kB worker (about 642 kB gzip), including the test samples.

- Test valid, unsigned, encrypted, tampered, malformed and multiple-signature PDFs. Include invalid byte ranges and resource limits.
- Use synthetic or appropriately authorised private fixtures. Never use real Aadhaar documents as fixtures.
- Benchmark verification time, memory use and bundle size. Record the test environment and limitations.

## 4. Web and export (FR-08–09)

- Deliver responsive, keyboard-accessible file selection, password entry, preview and results. Run verification in a worker.
- Confirm verification works offline after initial caching, transmits no document data or passwords and leaves no sensitive inputs in persistent storage.
- Compare an original download byte for byte with the input. Confirm reports or printable derivatives are separately labelled and make no claim to retain the original signature.

## 5. Release

- Review dependency licences and finalise the project licence.
- Prepare source, documentation, security reporting guidance and a self-hostable static build for publication. Publication is a separate release action subject to the repository's Git instructions.
