import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { LEDGER_BATCHES, cloneBatch } from "../js/batches.js";
import { computeFxTaxImpact, evaluateSanctionsScreen, getTreatyRule, reconcileBatch } from "../js/treasury-engine.js";
import { redactComplianceText } from "../js/vault-guard.js";
import { sealAuditReceipt, verifyAuditReceipt } from "../js/receipt-crypto.js";
import { LedgerStore } from "../js/store.js";
import { createStaticServer } from "../scripts/serve.mjs";
import { registerActions as registerBridgeActions } from "../bridge/bridge-actions.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

describe("FinLedger Guard — Treasury Reconciliation, FX/Tax Math, Privacy & SHA-256 Receipts", () => {
  it("reconciles all 3 multi-currency batches deterministically and reduces FX leakage via Local Rail Hedge Lock", () => {
    assert.equal(LEDGER_BATCHES.length, 3);
    for (const b of LEDGER_BATCHES) {
      const recon = reconcileBatch(cloneBatch(b.id));
      assert.ok(recon.totalInvoicedUsd > 50000);
      assert.ok(recon.totalFxLeakageUsd > 0);
      assert.ok(recon.recoverableSavingsUsd > 0);
      assert.equal(recon.lines.length, b.invoices.length);
    }

    const store = new LedgerStore();
    const before = store.reconcileCurrent();
    const res = store.applyFxHedge({ invoiceId: "INV-2026-884", rail: "local_hedge_lock" });
    assert.equal(res.ok, true);
    assert.ok(res.fxSpreadSavedUsd > 500);
    assert.ok(res.newTotalFxLeakageUsd < before.totalFxLeakageUsd);
  });

  it("evaluates bilateral WHT/VAT treaties safely (including prototype key safety) and screens sanctions", () => {
    const safeTreaty = getTreatyRule("constructor", "toString");
    assert.equal(safeTreaty.corridor, "US->EU-DE");
    assert.equal(safeTreaty.whtPct, 0);

    const vnImpact = computeFxTaxImpact({ amountUsd: 50000, currency: "USD", payerRegion: "US", payeeRegion: "VN", rail: "swift_wire" });
    assert.equal(vnImpact.whtPct, 5);
    assert.equal(vnImpact.whtUsd, 2500);

    const flagged = evaluateSanctionsScreen("Vostok Transit Holdings (Offshore Alias)", "EU-DE->VN");
    assert.equal(flagged.flagged, true);
    assert.equal(flagged.status, "HOLD");

    const clean = evaluateSanctionsScreen("Helvetia Cloud GmbH", "US->EU-DE");
    assert.equal(clean.flagged, false);
    assert.equal(clean.status, "CLEAR");
  });

  it("scrubs Private Tax & Bank Vault secrets, IBANs, EINs & emails and seals tamper-evident SHA-256 receipts", async () => {
    const store = new LedgerStore();
    store.setPrivateVaultField("iban", "DE89370400440532013000");
    store.setPrivateVaultField("taxId", "94-3829104");
    store.setPrivateVaultField("cfoEmail", "cfo@finledger.example");

    const pubState = store.readPublicState();
    assert.ok(!JSON.stringify(pubState).includes("DE89370400440532013000"));
    assert.ok(!JSON.stringify(pubState).includes("94-3829104"));

    const raw = "Wire to DE89370400440532013000 under EIN 94-3829104 cc cfo@finledger.example";
    const red = redactComplianceText(raw, store.privateVault);
    assert.ok(red.redactionCount >= 3);
    assert.ok(!red.sanitized.includes("DE89370400440532013000"));
    assert.ok(!red.sanitized.includes("94-3829104"));
    assert.ok(!red.sanitized.includes("cfo@finledger.example"));

    const sealed = await store.sealAuditRecord({ title: "Q4 Audit", memo: raw });
    assert.equal(sealed.ok, true);
    assert.match(sealed.receiptId, /^FL-[0-9A-F]{6}$/);
    assert.match(sealed.digest, /^[0-9a-f]{64}$/);

    const okCheck = await store.verifyReceiptByIdOrJson({ receiptId: sealed.receiptId });
    assert.equal(okCheck.valid, true);

    // 1-byte tamper test
    const tampered = structuredClone(store.receipts[0]);
    tampered.payload.totalFxLeakageUsd += 0.01;
    const badCheck = await verifyAuditReceipt(tampered);
    assert.equal(badCheck.valid, false);

    // Receipt metadata spoofing & malformed payload tests
    const badId = structuredClone(store.receipts[0]);
    badId.receiptId = "FL-BADBAD";
    assert.equal((await verifyAuditReceipt(badId)).valid, false);

    const badAlg = structuredClone(store.receipts[0]);
    badAlg.algorithm = "NONE";
    assert.equal((await verifyAuditReceipt(badAlg)).valid, false);

    const arrPayload = { ...store.receipts[0], payload: [] };
    assert.equal((await verifyAuditReceipt(arrPayload)).valid, false);
  });

  it("blocks spaced/lowercase IBANs, case-mismatched vault IBANs, and SWIFT/BIC codes without false positives", () => {
    const vault = { iban: "DE89370400440532013000" };

    const spaced = redactComplianceText("Wire to DE89 3704 0044 0532 0130 00 now via bank", {});
    assert.equal(spaced.sanitized, "Wire to [REDACTED:IBAN] now via bank");
    assert.equal(spaced.redactionCount, 1);

    const lower = redactComplianceText("Wire to de89370400440532013000", {});
    assert.equal(lower.sanitized, "Wire to [REDACTED:IBAN]");
    assert.equal(lower.redactionCount, 1);

    const vaultLower = redactComplianceText("Account de89370400440532013000", vault);
    assert.equal(vaultLower.sanitized, "Account [REDACTED:VAULT_IBAN]");
    assert.equal(vaultLower.redactionCount, 1);

    const frIban = redactComplianceText("Pay FR14 2004 1010 0505 0001 3M02 606 today", {});
    assert.equal(frIban.sanitized, "Pay [REDACTED:IBAN] today");
    assert.equal(frIban.redactionCount, 1);

    const bics = redactComplianceText("Route via SWIFT DEUTDEFF500 or COBADEFFXXX", {});
    assert.equal(bics.sanitized, "Route via SWIFT [REDACTED:SWIFT_BIC] or [REDACTED:SWIFT_BIC]");
    assert.equal(bics.redactionCount, 2);

    const labeled8 = redactComplianceText("Correspondent BIC: BNPAFRPP", {});
    assert.equal(labeled8.sanitized, "Correspondent BIC: [REDACTED:SWIFT_BIC]");

    // Zero false positives on normal SWIFT/treasury prose
    const cleanProse = "Reconciled 5 multi-currency invoices on SWIFT transfer clearing via GBP/EUR/JPY SWIFT wires.";
    const cleanRes = redactComplianceText(cleanProse, {});
    assert.equal(cleanRes.redactionCount, 0);
    assert.equal(cleanRes.sanitized, cleanProse);
  });

  it("handles null arguments, amountUsd=0 clamping, unknown batchId, and invalid overrideStatus safely", async () => {
    const zeroImpact = computeFxTaxImpact({ amountUsd: 0 });
    assert.equal(zeroImpact.invoicedUsd, 100);
    const nullImpact = computeFxTaxImpact(null);
    assert.equal(nullImpact.invoicedUsd, 48000);

    const store = new LedgerStore();
    const badStatus = store.screenCounterparty({ invoiceId: "INV-2026-881", overrideStatus: "BOGUS" });
    assert.equal(badStatus.ok, false);

    const registered = [];
    registerBridgeActions({ register: (action) => registered.push(action) });
    const byName = Object.fromEntries(registered.map((a) => [a.name, a]));

    assert.equal(byName.reconcile_invoice_batch.execute(null).batchId, "apac_eu_saas");
    assert.equal(byName.reconcile_invoice_batch.execute({ batchId: "unknown_batch" }).ok, false);
    assert.equal(byName.compute_fx_tax_impact.execute(null).invoicedUsd, 48000);
    assert.equal((await byName.verify_audit_seal.execute(null)).valid, false);
  });

  it("exposes 4 public read-only bridge actions with callerOrigins: ['*']", async () => {
    const registered = [];
    registerBridgeActions({ register: (action) => registered.push(action) });
    assert.equal(registered.length, 4);
    for (const a of registered) {
      assert.equal(a.effect, "read");
      assert.equal(a.availability, "bridge");
      assert.deepEqual(a.callerOrigins, ["*"]);
    }
    const receipt = await sealAuditReceipt({
      batchId: "apac_eu_saas",
      batchName: "Test",
      title: "Test",
      memo: "Clean",
      totalInvoicedUsd: 1000,
      totalFxLeakageUsd: 10,
      totalWhtUsd: 0,
      sanctionsHoldCount: 0,
      complianceScore: 95,
      invoiceFingerprint: "INV-1:swift_wire:CLEAR",
    });
    const verifyBridge = registered.find((a) => a.name === "verify_audit_seal");
    const vRes = await verifyBridge.execute({ receiptJson: JSON.stringify(receipt) });
    assert.equal(vRes.valid, true);
  });
});

describe("FinLedger Guard — Open Agentic Web Static Server, CORS & Manifest Alignment", () => {
  let server;
  let baseUrl;

  before(async () => {
    server = createStaticServer(ROOT);
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  it("serves all Open Agentic Web manifests with Access-Control-Allow-Origin: * and valid JSON", async () => {
    for (const rel of [
      "/agent-manifest.json",
      "/finledger_treasury.network.json",
      "/links.json",
      "/agent-mcp.json",
      "/.well-known/nsdeploy.json",
      "/.well-known/nsdeploy-agent.json",
      "/bridge/agent-manifest.json",
    ]) {
      const resp = await fetch(`${baseUrl}${rel}`, { headers: { Origin: "https://peer.example" } });
      assert.equal(resp.status, 200, `Expected 200 for ${rel}`);
      assert.equal(resp.headers.get("access-control-allow-origin"), "*");
      assert.equal(resp.headers.get("x-content-type-options"), "nosniff");
      const json = await resp.json();
      assert.equal(typeof json, "object");
    }
  });

  it("blocks path traversal, protocol-relative //, null bytes, and internal scripts/tests/package files", async () => {
    const rawGet = (rawPath) =>
      new Promise((resolve, reject) => {
        const u = new URL(baseUrl);
        const req = http.request({ hostname: u.hostname, port: u.port, path: rawPath, method: "GET" }, (res) => {
          res.resume();
          resolve(res.statusCode);
        });
        req.on("error", reject);
        req.end();
      });

    for (const p of [
      "//package.json",
      "/%2e%2e/secret.txt",
      "/../etc/passwd",
      "/index.html%00.js",
      "/package.json",
      "/PACKAGE.JSON",
      "/scripts/serve.mjs",
      "/tests/finledger.test.mjs",
    ]) {
      const st = await rawGet(p);
      assert.ok([400, 403, 404].includes(st), `Expected 400/403/404 for ${p}, got ${st}`);
    }
  });

  it("keeps agent-manifest.json and finledger_treasury.network.json 100% aligned with zero secrets", () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "agent-manifest.json"), "utf8"));
    const network = JSON.parse(fs.readFileSync(path.join(ROOT, "finledger_treasury.network.json"), "utf8"));

    assert.equal(manifest.networks[0].name, "finledger_treasury");
    assert.equal(manifest.networks[0].front_man, "treasury_director");
    assert.equal(manifest.llm_router.mock, false);

    const netTools = new Set(network.tools.map((t) => t.name));
    for (const act of manifest.actions.agentTools) {
      assert.ok(netTools.has(`website_${act}`), `Missing toolbox website_${act}`);
    }
    const raw = JSON.stringify(manifest) + JSON.stringify(network);
    assert.ok(!/sk-[a-zA-Z0-9_-]{16,}|otk_[a-zA-Z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|C:\\Users\\/i.test(raw));
  });
});
