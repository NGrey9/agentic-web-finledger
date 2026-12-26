# FinLedger Guard — Open Agentic Web Multi-Currency Treasury & Compliance Workbench

> **Built for the Cognizant Open Agentic Web Challenge (MVP Profile 0.3)** · **Zero External Dependencies** · **Static GitHub Pages / Vercel Ready** · **MIT License (browser `runtime/` Apache-2.0)**

**FinLedger Guard** is a 100% browser-local **Open Agentic Web (MVP Profile 0.3)** treasury reconciliation, FX spread recovery, bilateral tax-treaty, and sanctions compliance workbench — pairing an instant zero-key Swiss ledger UI with a **3-agent Neuro SAN network** (`treasury_director` → `fx_reconciler` + `compliance_auditor`), a browser-local **Private Tax & Bank Vault**, **Web Crypto SHA-256 audit seals**, and **4 reusable public Action Bridge tools**.

---

## Architecture Highlights

1. **Zero-Key Multi-Currency Treasury Engine (`js/treasury-engine.js`):**
   - Reconciles 3 curated cross-border invoice batches across `USD`, `EUR`, `GBP`, `SGD`, `JPY`, and `VND`.
   - Measures hidden SWIFT correspondent FX spread leakage (`165–240 bps`) vs **Local Rail Hedge Lock (`18 bps`)** with live SVG waterfall updates.
   - Evaluates bilateral withholding tax (`WHT %`) & VAT reverse-charge rules across `US`, `EU-DE`, `UK`, `SG`, `JP`, and `VN`, plus deterministic sanctions/shell-entity holds (`SAN-01`..`SAN-04`).
2. **3-Agent Neuro SAN Open Agentic Web Network (`finledger_treasury.network.json`):**
   - **`treasury_director`** (`front_man`) coordinates read-only batch audits & delegates FX/tax modeling to **`fx_reconciler`** and sanctions holds / redacted memo staging / confirmation-gated SHA-256 sealing & resets to **`compliance_auditor`**.
   - Irreversible actions (`seal_audit_record`, `reset_ledger_workspace`) always present a human-readable `<dialog>` confirmation modal (`site.js`) before executing.
3. **Browser-Local Private Tax & Bank Vault (`js/vault-guard.js`) + Web Crypto SHA-256 Seals (`js/receipt-crypto.js`):**
   - Sensitive IBANs (compact & spaced), SWIFT/BIC codes, EIN/TINs, and CFO emails stay strictly in browser memory, never enter LLM context or peer bridges, are automatically scrubbed (`[REDACTED:*]`), and sanitized compliance sign-offs seal to reproducible `FL-XXXXXX` SHA-256 digests with 1-byte tamper detection.
4. **4 Reusable Public Peer Bridge Actions (`bridge/bridge-actions.js`, `callerOrigins: ["*"]`):**
   - Any Open Agentic Website can invoke `get_ledger_state`, `reconcile_invoice_batch`, `compute_fx_tax_impact`, and `verify_audit_seal` read-only over `./bridge/action-bridge.html`.

---

## Quick Start (Zero Dependencies · Node >= 20)

```bash
git clone https://github.com/NGrey9/finledger-agentic-web.git
cd finledger-agentic-web
npm test       # Runs treasury math, vault redaction, SHA-256 tamper, bridge, CORS & security tests
npm run serve  # Serves at http://127.0.0.1:8095/ with Access-Control-Allow-Origin: *
```

## License

MIT © 2026 Thanh Nhan Nguyen (`NhanNT Studio`) · Browser runtime under `runtime/` is Apache-2.0 (`runtime/LICENSE.txt`).
