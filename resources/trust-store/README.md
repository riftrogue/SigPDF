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

## Optional offline revocation lists

Run `corepack pnpm refresh:crls` explicitly before building the phone harness. This maintenance command contacts the fixed public sources below over HTTPS without using any PDF, extracted URLs or certificate serial numbers from users. It verifies pinned issuer certificates and list signatures and requires the issuer's update interval to include the device time. A failure leaves the previous local snapshot in place. The command provides no rollback protection against replay of an older, still-current signed list.

The build embeds the ignored `local-crls.json` snapshot if present. A clean checkout starts with zero lists. Rebuild after refreshing. Verification rechecks each list against the actual trusted path and current clock. Issuer pins in the refresh script cannot authorize a document signer. Refreshing does not change the trust store.

The table follows the order in the diagnostic report. Additional selected files follow in selection order. Observations are from 2026-12-18 UTC and can change on refresh.

| Public issuer | thisUpdate (UTC date) | nextUpdate (UTC date) | Local age check |
| --- | --- | --- | --- |
| [CCA India 2022](https://cca.gov.in/root_certificate.html) | 2026-12-09 | 2027-01-15 | Stale |
| [Capricorn CA 2022](https://www.certificate.digital/digital-repository/) | 2026-12-18 | 2026-12-26 | Within seven days |
| [Capricorn Document Signer 2022](https://www.certificate.digital/digital-repository/) | 2026-12-18 | 2026-12-26 | Within seven days |
| [SignX CA 2022](https://www.signxca.com/repository/crl/) | 2026-08-31 | 2027-08-31 | Stale |

Section 4.9.7 of the [RCAI practice statement](https://cca.gov.in/sites/files/pdf/root-CA/RCAI-INDIA-CPS-VER-4.5.pdf#page=25) describes issuance at least every seven days. [Capricorn's practice statement](https://www.certificate.digital/repository/cps-v4.1.0.pdf#page=29) describes at least every 24 hours. Publication guidance cannot establish that the retrieved copy is the latest. Keep the seven-day cap and the issuer's earlier expiry where applicable. An unrelated list supplies no evidence for the certificate being checked.

The [SignX Class 3 Organization list](https://signxca.com/repository/crl/SignXClass3Organization.crl) measured 328,854 bytes and 8,507 entries. It exceeds both the 256 KiB and 8,192-entry limits and is excluded. No issuer coverage for e-Aadhaar is assumed.
