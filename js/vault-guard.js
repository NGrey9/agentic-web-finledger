// FinLedger Guard — Browser-Local Private Tax & Bank Vault Egress Redactor.
// Guarantees IBANs, EIN/TIN numbers, emails, secret tokens, and explicit Private Bank Vault
// entries are scrubbed BEFORE staging compliance memos or sealing SHA-256 audit receipts.

const EGRESS_PATTERNS = Object.freeze([
  { tag: "IBAN", re: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g },
  { tag: "TAX_ID", re: /\b\d{2}-\d{7}\b/g },
  { tag: "EMAIL", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { tag: "SECRET", re: /\b(?:sk-[A-Za-z0-9_-]{12,}|otk_[A-Za-z0-9_-]{10,}|ghp_[A-Za-z0-9]{12,})\b/g },
]);

export function redactComplianceText(rawText, vault = {}) {
  let sanitized = String(rawText ?? "");
  const findings = [];

  // 1. Scrub explicit Private Tax & Bank Vault values first
  for (const [field, value] of Object.entries(vault || {})) {
    const cleanVal = String(value ?? "").trim();
    if (cleanVal.length >= 4 && sanitized.includes(cleanVal)) {
      sanitized = sanitized.split(cleanVal).join(`[REDACTED:VAULT_${field.toUpperCase()}]`);
      findings.push({ type: `VAULT_${field.toUpperCase()}`, note: "Scrubbed private browser vault secret" });
    }
  }

  // 2. Scrub structural financial PII patterns
  for (const pat of EGRESS_PATTERNS) {
    sanitized = sanitized.replace(pat.re, () => {
      findings.push({ type: pat.tag, note: `Scrubbed ${pat.tag} pattern` });
      return `[REDACTED:${pat.tag}]`;
    });
  }

  return {
    sanitized,
    redactionCount: findings.length,
    findings,
  };
}
