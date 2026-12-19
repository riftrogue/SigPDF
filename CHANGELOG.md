# SigPDF changelog

## Unreleased

## 0.0.9 (development)

- Separate current-time and historical decisions, expose policy time and warnings, and reserve long-term validation.
- Track per-certificate status, signed CRL metadata, issuer deadlines and number conflicts. Check refreshes against the previous authenticated snapshot.
- Require independent field, page, gap and classic xref binding for positive decisions. Preserve separate failures and incomplete evidence.

## 0.0.8 (development)

- Recognize seven public CA fingerprints and report extension presence without sharing certificate data or URLs.
- Add (n)Code and SignX organization lists to explicit offline refresh. Apply daily CRL age caps to recognized (n)Code and Capricorn issuers.
- Raise local list limits to 512 KiB and 16,384 entries. Support bounded non-critical reason and invalidity date extensions.

## 0.0.7 (development)

- Add manual refresh of selected Indian public CRLs, local file selection and per-certificate status in the phone harness.
- Accept bounded offline DER issuer CRLs for current signer paths and report local evidence separately.

## 0.0.6 (development)

- Restrict local diagnostics to fixed labels and signature numbers. Clarify inconclusive discovery.
- Record independent integrity comparisons and a private Android compatibility check. Test evidence freshness boundaries and unresolved verdicts.

## 0.0.5 (development)

- Count malformed signature slots against the 4 MiB allocation budget before decoding.
- Test signed-byte mutations, malformed CMS and ranges, parser limits and worker recovery at the 10 MiB input limit.
- Run local harness verification in a dedicated worker with cancellation, a 30-second timeout and elapsed time and frame gap measurements.
- Add synthetic engine benchmarks and a smoke test for the bundled worker.

## 0.0.4 (development)

- Treat shared signature slots as ambiguous. Limit cumulative signed spans to 64 MiB and reject excessive CMS certificate sets before path processing.
- Add synthetic regression tests for truncated inputs, malformed ranges, conflicting signed attributes and embedded payloads.
- Support a limited `ETSI.CAdES.detached` profile with signed SHA-2 certificate references and optional issuer and serial checks. Report certificate mismatches separately.
- Report signer path and revocation checks at trusted RFC 3161 token times alongside current checks. Require explicit timestamp policies and authority trust and revocation checks at both instants.
- Check signed Adobe CRL archives offline. Verify issuer signatures over the original bytes and scan current lists one entry at a time.
- Recognize selected CCA subscriber document-signing purposes on paths to the pinned CCA India 2022 root. Record public Gazette compatibility results.
- Accept signature slots up to 256 KiB with a 4 MiB combined limit. Report CMS node and nesting limits separately from cryptographic failures.
- Read global OCSP and CRL streams from supported PDF security stores and verify directly authorized delegated OCSP responders offline. Report each observation’s origin.
- Summarize inspected documents and report every conclusive failure and unresolved check per signature. Preserve mixed results across multiple signatures.
- Check issuer-signed OCSP responses and full CRLs embedded in CMS offline. Report per-certificate observations and reject verified revocations independently of signed-byte integrity.
- Check embedded RFC 3161 signature timestamp tokens and their authority paths for a limited profile. Report missing tokens as `absent` after successful inspection.
- Report structural coverage, later updates and unexplained trailing data per signature. Replace the placeholder modification status with an observation and a separate permission result.
- Evaluate signed DocMDP and FieldMDP rules for a limited set of unencrypted classic PDF updates. Reject detected prohibited edits independently of integrity and trust.
- Compare up to eight classic updates, including nested page trees and direct-length streams. Report object changes in order and detect selected prohibited page edits in encrypted PDFs.

## 0.0.3 (development)

- Support RSA PKCS#1 v1.5 with SHA-384 and SHA-512, RSA-PSS and ECDSA for detached CMS and certificate signatures. Report the CMS algorithm and EC curve.
- Add a trusted synthetic ECDSA chain to the phone harness with a sample-only trust store.

## 0.0.2 (development)

- Bundle the CCA India 2022 development root and support caller-configured offline trust stores.
- Check current certificate dates, CA authorization, key usage, extended key usage and path length. Report the evaluation time, trust store state and indexed trust issues.
- Replace the public `trust: "unchecked"` result with `trusted`, `untrusted` or `indeterminate`. Untrusted paths now fail overall validity even when signed-byte integrity passes. The built-in self-signed examples demonstrate this case.
- Report revocation as unknown and timestamps as unchecked. No signature receives an overall valid result.

## 0.0.1 (development)

- Open encrypted PDFs locally, discover signature candidates and check detached RSA/SHA-256 CMS integrity.
- Inspect signer certificates and build bounded candidate paths from embedded certificates.
