// FinLedger Guard — Web Crypto SHA-256 Treasury Audit Receipt Sealer & Verifier.

export async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(String(text ?? ""));
  const buf = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function canonicalPayloadString(payload) {
  return JSON.stringify({
    batchId: payload.batchId,
    batchName: payload.batchName,
    title: payload.title,
    memo: payload.memo,
    totalInvoicedUsd: payload.totalInvoicedUsd,
    totalFxLeakageUsd: payload.totalFxLeakageUsd,
    totalWhtUsd: payload.totalWhtUsd,
    sanctionsHoldCount: payload.sanctionsHoldCount,
    complianceScore: payload.complianceScore,
    invoiceFingerprint: payload.invoiceFingerprint,
    sealedAt: payload.sealedAt,
  });
}

export async function sealAuditReceipt(payload) {
  const sealedAt = payload.sealedAt || new Date().toISOString();
  const body = { ...payload, sealedAt };
  const digest = await sha256Hex(canonicalPayloadString(body));
  return {
    receiptId: `FL-${digest.slice(0, 6).toUpperCase()}`,
    algorithm: "SHA-256",
    digest,
    payload: body,
  };
}

export async function verifyAuditReceipt(receipt) {
  if (!receipt || typeof receipt !== "object" || !receipt.payload || typeof receipt.digest !== "string") {
    return { ok: false, valid: false, reason: "Missing receipt payload or SHA-256 digest." };
  }
  const recomputed = await sha256Hex(canonicalPayloadString(receipt.payload));
  const valid = recomputed === receipt.digest;
  return {
    ok: true,
    valid,
    receiptId: receipt.receiptId || "UNKNOWN",
    expectedDigest: receipt.digest,
    recomputedDigest: recomputed,
    reason: valid
      ? "VERIFIED: Recomputed Web Crypto SHA-256 matches sealed treasury receipt byte-for-byte."
      : "ALERT: Tampering detected! Recomputed SHA-256 does not match sealed treasury digest.",
  };
}
