# SigPDF changelog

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
