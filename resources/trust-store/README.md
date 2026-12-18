# Local PDF trust anchors

The `india-1` development bundle contains **CCA India 2022**. The [CCA root list](https://cca.gov.in/root_certificate.html) also lists a special-purpose root. We exclude SPL because the [RCAI certification practice statement, section 1.3.2](https://cca.gov.in/sites/files/pdf/root-CA/RCAI-INDIA-CPS-VER-4.5.pdf#page=14) assigns the special-purpose hierarchy to SSL and code signing. Expired roots are excluded. Historical validation needs a separate policy.

## Provenance

| Field | Value |
| --- | --- |
| Retrieved | 2026-12-18 |
| Source | [CCA India 2022 certificate](https://cca.gov.in/cca/sites/default/files/files/CCAIndia2022.cer) |
| Cross-check | [Capricorn repository](https://www.certificate.digital/digital-repository/) and its [root copy](https://www.certificate.digital/repository/CCAIndia2022.cer) |
| Subject and issuer | C=IN, O=India PKI, CN=CCA India 2022 |
| Serial | `762433EBDB26765A8560CD0AA82FE117` |
| Validity in UTC | 2022-02-02 12:04:37 through 2042-02-02 12:04:37 |
| Key | RSA 4096 |
| SHA-256 of DER | `9A:3F:D3:17:67:98:E8:42:DD:CB:12:C2:62:F1:1C:FA:CC:A7:0A:8B:84:C6:EA:6F:DA:30:84:2A:95:A9:4C:D8` |

The two HTTPS downloads produced identical DER bytes. The PEM here normalizes line breaks. Node and PKI.js verified the self-signature. A local check also linked the public [Capricorn CA 2022 certificate](https://www.certificate.digital/repository/CapricornCA2022.cer) to this root. Only the root is bundled.

The SHA-256 value was computed locally. The [CCA out-of-band thumbprint check](https://cca.gov.in/root_ca_faq.html) has not been performed. A self-signature and a matching hash stored alongside the certificate cannot independently authenticate the distribution. Record independent confirmation before relying on these pins for production trust decisions.

## Maintenance

1. Review root purpose, provenance and independent thumbprint evidence. Add only public CA certificates, one canonical PEM per ID. Never derive trust anchors from input PDFs.
2. Review the DER SHA-256 pin and HTTPS source in `manifest.json`, bump the store version and update the pin test and provenance notes.
3. Run `node resources/trust-store/bundle.mjs` from the repository root. Review the generated engine module and run `corepack pnpm test`. The test command checks that the bundled data matches the manifest and PEM.

The generator runs offline. The runtime ships the DER bytes in the engine module and never downloads roots or CRLs. Updated anchors require an updated bundle. Matching an anchor enables the [current-time policy checks](../../ARCHITECTURE.md#current-time-certificate-path-validation). Revocation and signing-time evidence remain unresolved.
