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

Run `corepack pnpm refresh:crls` explicitly before building the phone harness. This maintenance command contacts the fixed public sources below over HTTPS without using any PDF, extracted URLs or certificate serial numbers from users. It verifies pinned issuer certificates and list signatures and requires the issuer's update interval to include the device time. A failure leaves the previous local snapshot in place. The command reauthenticates the previous snapshot and rejects decreasing numbers, reversed issuance dates and changed signed contents under an existing number. This assumes the same source order. A deleted or replaced snapshot loses that history. There is no durable anti-rollback store.

The build embeds the ignored `local-crls.json` snapshot if present. A clean checkout starts with zero lists. Rebuild after refreshing. Verification rechecks each list against the actual trusted path and current clock. Issuer pins in the refresh script cannot authorize a document signer. Refreshing does not change the trust store.

The order below matches phone diagnostics. Manual files follow in selection order. Seven bundled lists leave one additional slot, subject to the 1 MiB total. These are observations on 2026-12-19 UTC. Refresh before relying on the data.

| Issuer profile | thisUpdate UTC | nextUpdate UTC | Maximum local age |
| --- | --- | --- | --- |
| [cca-india-2022](https://cca.gov.in/root_certificate.html) | Dec 9 | Jan 15 2027 | 720 h with earlier issuance deadline |
| [capricorn-ca-2022](https://www.certificate.digital/digital-repository/) | Dec 19 | Dec 27 | 24 h |
| [capricorn-document-signer-2022](https://www.certificate.digital/digital-repository/) | Dec 19 | Dec 27 | 24 h |
| [signx-ca-2022](https://www.signxca.com/repository/crl/) | Aug 31 | Aug 31 2027 | 168 h |
| [signx-organization-2022](https://signxca.com/repository/crl/SignXClass3Organization.crl) | Dec 17 | Dec 24 | 168 h |
| [ncode-ca-2022](https://www.ncodesolutions.com/repository/ncodeca22.crl) | Dec 18 | Dec 25 | 24 h |
| [ncode-dsc-2022](https://www.ncodesolutions.com/repository/ncodeca22subca1.crl) | Dec 19 | Dec 26 | 24 h |

The age caps are conservative SigPDF choices. [RCAI CPS 4.6 §§4.9.7–8](https://cca.gov.in/sites/files/pdf/root-CA/RCAICPS.pdf#page=25) describes publication every 30 days and issuance at least every seven days. Until clarified, use the earlier issuance deadline plus five minutes of clock tolerance and an absolute 30-day local limit. The observed 37-day signed interval alone cannot resolve that discrepancy. The 24-hour caps reflect daily publication for [Capricorn](https://www.certificate.digital/repository/cps-v4.1.0.pdf#page=29) and [(n)Code](https://www.ncodesolutions.com/PDF/CPS/06_CPS-Ver-4-1-1.pdf#page=28). Keep the seven-day default for SignX pending review. The signed nextUpdate always takes precedence if earlier. Recheck publication policies during issuer maintenance. On December 19 the official endpoints returned CCA 318 (December 9 06:58:47 UTC through January 15 06:58:47 UTC), (n)Code 1713 and DSC 10308. All three passed issuer, signature, key identifier and complete-list checks. CCA 318 passed for the public (n)Code CA as of issuance but was publication-overdue at inspection. List 1713 passed for its public DSC sub-CA. A personal signer was unavailable for a new serial check. SignX CA 14 exceeded its age limit and encodes an empty revokedCertificates sequence. The refresh preserves that signed list with a warning. The engine cannot use this encoding to establish good status.

### Public certificate provenance

The [profile table](../../packages/engine/src/trust/issuers.ts) matches SHA-256 over exact certificate DER. The verifier labels only recognized path certificates above the signer after integrity and path checks. An unrecognized issuer remains unrecognized even if its name matches. The report exposes URI and policy presence only. It makes no assertion of UIDAI authorization. No certificate URLs are contacted.

The two public (n)Code PEMs are normalized from the [CA](https://www.ncodesolutions.com/repository/CA-Services-2022/ncodeca22.rar) and [DSC sub-CA](https://www.ncodesolutions.com/repository/CA-Services-2022/ncodeca22Subca1.rar) archives. Their certificate signatures link to CCA India 2022. The SignX organization certificate pin was cross-checked against a trusted public Gazette path. These are maintenance inputs only. They do not add anchors or fill missing PDF path entries.

The (n)Code host omitted a TLS intermediate during testing. The refresh command supplies [Sectigo OV R36](http://crt.sectigo.com/SectigoPublicServerAuthenticationCAOVR36.crt) only for that host after checking the pinned digest and issuer signature against a Node TLS root. Normal hostname and chain verification remain enabled. The TLS certificate is excluded from PDF trust. If the site rotates chains, review the TLS configuration before updating.
