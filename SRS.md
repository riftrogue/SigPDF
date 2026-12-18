# SigPDF — Software Requirements Specification

**Specification version** 0.1 (draft)

**Initial software version** 0.0.1

## 1. Purpose

SigPDF is a free, open-source, offline-first utility for verifying existing PDF digital signatures without Adobe Reader, application installation or document uploads. The initial focus is Indian documents such as e-Aadhaar, e-PAN, government certificates and DSC-signed documents. The engine targets signed PDFs generally.

## 2. Scope

The project consists of a reusable TypeScript verification engine, a separate export package and a lightweight responsive Progressive Web App (PWA). Other JavaScript applications may use the engine directly. A future Android application could use a suitable runtime or bridge.

Creating digital signatures, authenticating Aadhaar identities and editing documents are outside the initial release.

## 3. Functional requirements

| ID | Requirement |
| --- | --- |
| FR-01 | Accept PDF bytes (`Uint8Array`), an optional password and verification configuration. Support password-protected PDFs and distinguish missing and incorrect passwords. |
| FR-02 | Discover embedded digital signatures and extract their signed byte ranges, CMS data and available signer certificates. |
| FR-03 | Verify cryptographic integrity against the original signed bytes using supported CMS/PKCS#7 algorithms. |
| FR-04 | Validate certificate chains against explicitly trusted roots, including official Indian CCA roots. Evaluate certificate validity and applicable signing-time evidence. |
| FR-05 | Assess signature coverage and document revisions, including potentially prohibited changes. Report uncertainty when analysis is incomplete. |
| FR-06 | Return structured per-signature results for integrity, certificate trust and validity, coverage, modifications, timestamps and revocation. Distinguish valid, invalid, indeterminate and unsigned documents. |
| FR-07 | Support offline verification. Report unavailable revocation evidence as unknown. Future online OCSP or CRL checks require explicit consent. |
| FR-08 | Provide local file selection, password entry, verification results and a PDF preview with clearly identified verification indicators. |
| FR-09 | Offer the unchanged original for download separately from a verification report or clearly labelled printable derivative with a verification indicator. Never imply that a derivative retains the original digital signature. |

### Result interpretation

- Report a signature as valid only when every check required by the verification policy passes. Integrity alone cannot establish certificate trust or full validity.
- Report a conclusive failure of a required check as invalid. If no required check has conclusively failed and a required check remains unresolved, report indeterminate. Identify unsupported checks explicitly.
- Report unsigned only after signature discovery completes and finds no signatures. A password error, parsing failure or resource limit must never produce an unsigned result.
- Preserve individual results for multiple signatures. Document-level reporting must disclose unresolved checks and failures for each signature.

## 4. Non-functional requirements

- **Privacy.** Never upload documents or passwords. Do not persist sensitive inputs or use analytics, advertisements or accounts.
- **Security.** Treat PDFs as untrusted. Disable embedded scripting and automatic external actions, validate byte ranges, impose resource limits and use established cryptographic libraries.
- **Correctness.** Preserve the original bytes throughout verification and export. Apply the result rules in section 3.
- **Performance.** Avoid unnecessary copies and rendering during verification. Use web workers and benchmark execution time, memory and bundle size before optimising.
- **Portability.** Keep the engine independent of the DOM, UI frameworks, file pickers and platform storage. Isolate runtime dependencies behind adapters.
- **Accessibility.** Provide a minimal, responsive, keyboard-accessible interface. Communicate status through text as well as any colour indicators.
- **Offline operation.** After successful caching, verification must work without connectivity while the browser retains the cached assets. Bundle dependencies locally without external CDNs. Cache only application assets and bundled trust data.
- **Maintainability.** Use strict TypeScript, modular public APIs and automated tests. Document trust-store provenance.

## 5. Architecture and technology

The engine accepts PDF bytes, an optional password and verification configuration and returns structured results. The web application depends on the engine. No backend or database is required. [Architecture](ARCHITECTURE.md) describes package boundaries, candidate libraries and tooling.

## 6. Standards and references

- [ISO 32000 — PDF specifications](https://pdfa.org/sponsored-standards/)
- [RFC 5652 — Cryptographic Message Syntax](https://www.rfc-editor.org/rfc/rfc5652)
- [RFC 5280 — X.509 PKI certificates and CRLs](https://www.rfc-editor.org/rfc/rfc5280)
- [RFC 3161 — Time-Stamp Protocol](https://www.rfc-editor.org/rfc/rfc3161)
- [RFC 6960 — OCSP](https://www.rfc-editor.org/rfc/rfc6960)
- ETSI EN 319 142 — PAdES digital signatures (incremental support target)
- [Controller of Certifying Authorities, India](https://cca.gov.in/) — official trust certificate sources

These references guide implementation. Full standards compliance has yet to be established.

## 7. Milestones and acceptance criteria

The [roadmap](ROADMAP.md) defines acceptance criteria for the proof of concept, core engine, reliability, web and export, and release milestones. Use synthetic or appropriately authorised private fixtures. Never use real Aadhaar documents as test fixtures.

## 8. Open decisions and constraints

- Validate PDF parsing and export libraries with representative encrypted PDF workflows before final selection. Synthetic tests alone cannot establish compatibility with all issued documents.
- Complete revision analysis, trusted timestamp handling and revocation validation require further implementation and testing. Offline verification cannot guarantee current revocation status.
- Apache 2.0 is proposed, subject to dependency licence review.
- Android distribution, additional trust stores and broader signature format support are future work.
