import { fromDER, OctetString, Sequence } from "asn1js";
import { ContentInfo, IssuerAndSerialNumber, SignedData, SignedDataVerifyError, TSTInfo, type SignerInfo } from "pkijs";
import { checkBinding } from "../cms/binding.ts";
import { buildChain } from "../certificates/chain.ts";
import { inspectCertificate } from "../certificates/inspect.ts";
import { embeddedCertificates, exceedsCertificateLimit, supportedAttributes } from "../cms/profile.ts";
import { digest, signatureAlgorithm } from "../crypto/algorithms.ts";
import { loadTrustStore, type LoadedStore } from "../trust/store.ts";
import type { Dss } from "../pdf/dss.ts";
import { checkRevocation } from "../revocation/check.ts";
import { validatePath } from "../trust/validate.ts";
import type { TimestampResult } from "../types.ts";

const signatureTimestamp = "1.2.840.113549.1.9.16.2.14";
const tstInfo = "1.2.840.113549.1.9.16.1.4";

export type TimestampContext = {
  store: LoadedStore;
  policies: ReadonlySet<string>;
  dss: Dss;
  now: Date;
};

export async function inspectTimestamp(
  signer: SignerInfo, context?: TimestampContext,
): Promise<TimestampResult> {
  const unsupported = { timestamp: "unsupported" } as const;
  const failed = { timestamp: "failed" } as const;
  const unknown = { timestamp: "indeterminate" } as const;
  try {
    const attrs = signer.unsignedAttrs?.attributes.filter(a => a.type === signatureTimestamp) ?? [];
    if (!attrs.length) return { timestamp: "absent" };
    if (attrs.length !== 1 || attrs[0]!.values.length !== 1 || signer.signature.idBlock.isConstructed) return unsupported;
    const info = new ContentInfo({ schema: attrs[0]!.values[0] });
    if (info.contentType !== "1.2.840.113549.1.7.2") return unsupported;
    if (exceedsCertificateLimit(info)) return unsupported;
    const cms = new SignedData({ schema: info.content });
    const content = cms.encapContentInfo.eContent;
    if (cms.encapContentInfo.eContentType !== tstInfo || !(content instanceof OctetString) ||
        content.idBlock.isConstructed || cms.signerInfos.length !== 1 || cms.version !== 3) return unsupported;
    const bytes = content.valueBlock.valueHexView;
    const decoded = fromDER(bytes, { maxDepth: 12, maxNodes: 128 });
    if (decoded.offset !== bytes.length || !(decoded.result instanceof Sequence) ||
        decoded.result.valueBlock.value.length !== 5) return unsupported;
    // Restrict this profile to UTC whole seconds. Reject normalized invalid dates.
    const encodedTime = decoded.result.valueBlock.value[4]!.valueBeforeDecodeView;
    if (encodedTime.length !== 17 || encodedTime[0] !== 24 || encodedTime[1] !== 15) return unsupported;
    const token = new TSTInfo({ schema: decoded.result });
    const utc = token.genTime.toISOString().replace(/[-:T]/g, "").replace(".000Z", "Z");
    if (utc !== String.fromCharCode(...encodedTime.subarray(2))) return unsupported;
    const imprint = digest(token.messageImprint.hashAlgorithm);
    if (token.version !== 1 || !imprint || token.messageImprint.hashedMessage.idBlock.isConstructed ||
        token.messageImprint.hashedMessage.valueBlock.valueHexView.length !== imprint.size) return unsupported;

    const tsa = cms.signerInfos[0]!;
    const sid = tsa.sid;
    const hash = digest(tsa.digestAlgorithm);
    if (!(sid instanceof IssuerAndSerialNumber) || !hash ||
        !cms.digestAlgorithms.some(a => digest(a) === hash) ||
        !supportedAttributes(tsa, hash.size, tstInfo)) return unsupported;
    const embedded = embeddedCertificates(info, cms);
    const matches = embedded.filter(({ cert }) =>
      cert.issuer.isEqual(sid.issuer) && cert.serialNumber.isEqual(sid.serialNumber));
    if (matches.length !== 1) return unknown;
    const leaf = matches[0]!;
    if (!signatureAlgorithm(tsa.signatureAlgorithm, leaf.cert.subjectPublicKeyInfo.algorithm,
        tsa.signature.valueBlock.valueHexView, tsa.digestAlgorithm)) return unsupported;
    const binding = await checkBinding(tsa, leaf);
    if (binding === "mismatch") return failed;
    if (binding === "indeterminate") return unknown;
    if (binding !== "matched") return unsupported;

    // PKI.js verifies the TSTInfo imprint over data before checking the CMS signature.
    const data = signer.signature.valueBlock.valueHexView.slice().buffer;
    if (!await cms.verify({ signer: 0, data, checkChain: false })) return failed;
    const now = context?.now ?? new Date();
    if (token.genTime > now) return unknown;
    const local = context?.store ?? await loadTrustStore(null);
    const details = await inspectCertificate(leaf.cert, leaf.bytes.slice());
    const chain = await buildChain(leaf, details, embedded, local.anchors);
    const authorityPath = validatePath(chain, local, token.genTime, "timestamp");
    // A backdated token from a compromised TSA must not rely on historical status alone.
    const currentAuthorityPath = validatePath(chain, local, now, "timestamp");
    const dss = context?.dss ?? { status: "absent", entries: [] };
    const then = await checkRevocation(cms.crls, dss, chain, authorityPath.trust, token.genTime);
    const current = await checkRevocation(cms.crls, dss, chain, currentAuthorityPath.trust, now);
    const policyAccepted = context?.policies.has(token.policy) ?? false;
    const rejected = authorityPath.trust === "untrusted" ||
      then.revocation === "revoked" || current.revocation === "revoked";
    const trusted = policyAccepted && authorityPath.trust === "trusted" &&
      currentAuthorityPath.trust === "trusted" && then.revocation === "good" && current.revocation === "good";
    return {
      timestamp: rejected ? "failed" : trusted ? "trusted" : "indeterminate",
      timestampEvidence: {
        claimedTime: token.genTime.toISOString(), policyOid: token.policy,
        tokenIntegrity: "passed", policyAccepted, authorityPath, revocation: then.revocation,
        currentAuthorityPath, currentRevocation: current.revocation,
      },
    };
  } catch (error) {
    if (error instanceof SignedDataVerifyError && error.code === 15) return failed;
    return unknown;
  }
}
