import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ShareFenceEngine,
  scanPii,
  validateCnId,
  validateIban,
  validateLuhn,
  validateUsSsn
} from "../src/pii-engine.mjs";
import { createShareFenceServer } from "../src/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, "../bin/server.mjs");

// Synthetic checksum-valid fixtures (generated purely for automated tests).
const VALID_CN_ID = "110105199003070017";
const INVALID_CN_ID_CHECKSUM = "110105199003070018";
const INVALID_CN_ID_DATE = "110105199002300015";
const VALID_CN_MOBILE = "13800138000";
const VALID_CN_LANDLINE = "021-68881234";
const VALID_BANK_CARD = "4532-0151-1283-0366";
const INVALID_BANK_CARD = "4532-0151-1283-0367";
const VALID_EMAIL = "ops.lead@enterprise-example.test";
const VALID_SSN = "123-45-6789";
const INVALID_SSN = "666-45-6789";
const VALID_IBAN = "DE89 3704 0044 0532 0130 00";
const INVALID_IBAN = "DE89 3704 0044 0532 0130 01";

function runStdioSession(requests) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [BIN_PATH], {
      stdio: ["pipe", "pipe", "pipe"]
    });

    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0) {
        reject(new Error(`Server exited with code ${code}. stderr=${stderr}`));
        return;
      }
      const lines = stdout
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => JSON.parse(l));
      resolve({ responses: lines, stderr });
    });

    for (const req of requests) {
      child.stdin.write(`${JSON.stringify(req)}\n`);
    }
    child.stdin.end();
  });
}

test("validators verify GB11643 CN ID, Luhn bank card, US SSN, and ISO 13616 IBAN", () => {
  assert.equal(validateCnId(VALID_CN_ID), true);
  assert.equal(validateCnId(INVALID_CN_ID_CHECKSUM), false);
  assert.equal(validateCnId(INVALID_CN_ID_DATE), false);

  assert.equal(validateLuhn(VALID_BANK_CARD), true);
  assert.equal(validateLuhn(INVALID_BANK_CARD), false);

  assert.equal(validateUsSsn(VALID_SSN), true);
  assert.equal(validateUsSsn(INVALID_SSN), false);

  assert.equal(validateIban(VALID_IBAN), true);
  assert.equal(validateIban(INVALID_IBAN), false);
});

test("scanPii detects all regulated types while suppressing BOM SKUs, order IDs, and timestamps", () => {
  const sampleText = [
    `Customer ID: ${VALID_CN_ID}, mobile: ${VALID_CN_MOBILE}, office: ${VALID_CN_LANDLINE}.`,
    `Settlement card: ${VALID_BANK_CARD}, wire IBAN: ${VALID_IBAN}, SSN: ${VALID_SSN}, email: ${VALID_EMAIL}.`,
    `Non-PII metadata: BOM-13800138000, SKU-4532015112830366, ORD-${VALID_CN_ID}, ts=1735430400000, badId=${INVALID_CN_ID_CHECKSUM}.`
  ].join("\n");

  const report = scanPii(sampleText);
  assert.equal(report.hasPii, true);
  assert.equal(report.countsByType.CN_ID, 1);
  assert.equal(report.countsByType.CN_MOBILE, 1);
  assert.equal(report.countsByType.CN_LANDLINE, 1);
  assert.equal(report.countsByType.BANK_CARD, 1);
  assert.equal(report.countsByType.IBAN, 1);
  assert.equal(report.countsByType.US_SSN, 1);
  assert.equal(report.countsByType.EMAIL, 1);
  assert.ok(report.suppressedFalsePositives.length >= 4);
});

test("scanPii detects composite JSON PII fields and suppresses technical JSON keys", () => {
  const record = {
    order_id: "ORD-20261229-13800138000",
    bom_code: "BOM-4532015112830366",
    epoch_ms: 1735430400000,
    customer: {
      contact_name: "Lin Wei",
      delivery_address: "428 West Nanjing Rd, Unit 1204, Shanghai",
      mobile: VALID_CN_MOBILE,
      email: VALID_EMAIL
    }
  };

  const report = scanPii(record);
  assert.equal(report.inputFormat, "json");
  assert.equal(report.countsByType.FIELD_NAME, 1);
  assert.equal(report.countsByType.FIELD_ADDRESS, 1);
  assert.equal(report.countsByType.CN_MOBILE, 1);
  assert.equal(report.countsByType.EMAIL, 1);
  assert.equal(report.compositeAlerts.length, 1);
  assert.equal(report.compositeAlerts[0].risk, "high");
  assert.ok(report.suppressedFalsePositives.length >= 2);
});

test("redactPayload seals PII in AES-256-GCM vault with deterministic coreference and role-aware restorePayload", () => {
  const engine = new ShareFenceEngine();
  const payload = `Primary contact ${VALID_CN_MOBILE}, backup confirm ${VALID_CN_MOBILE}, ID ${VALID_CN_ID}, email ${VALID_EMAIL}.`;

  const redacted = engine.redactPayload(payload, { sessionId: "sess-custom-furniture-01" });
  assert.ok(redacted.vaultId.startsWith("sfv_"));
  assert.equal(redacted.encryptionAlgorithm, "aes-256-gcm");
  assert.equal(redacted.tokenCount, 3);
  assert.ok(!redacted.redactedPayload.includes(VALID_CN_ID));
  assert.ok(!redacted.redactedPayload.includes(VALID_CN_MOBILE));
  assert.ok(!redacted.redactedPayload.includes(VALID_EMAIL));
  // Identical mobile appears twice and maps to the exact same token.
  const phoneMatches = redacted.redactedPayload.match(/\[PII_PHONE_01\]/g) || [];
  assert.equal(phoneMatches.length, 2);

  // Role 1: frontline_agent stays fully redacted.
  const frontline = engine.restorePayload({
    redactedPayload: redacted.redactedPayload,
    vaultId: redacted.vaultId,
    role: "frontline_agent",
    actorId: "agent_east_07",
    reason: "ticket_reply"
  });
  assert.equal(frontline.accessLevel, "redacted_only");
  assert.equal(frontline.tokensRestored, 0);
  assert.equal(frontline.restoredPayload, redacted.redactedPayload);

  // Role 2: regional_manager receives partially masked values.
  const manager = engine.restorePayload({
    redactedPayload: redacted.redactedPayload,
    vaultId: redacted.vaultId,
    role: "regional_manager",
    actorId: "mgr_east_02",
    reason: "escalation_check"
  });
  assert.equal(manager.accessLevel, "partial_masked_restore");
  assert.equal(manager.tokensRestored, 3);
  assert.ok(manager.restoredPayload.includes("138****8000"));
  assert.ok(manager.restoredPayload.includes("110105********0017"));
  assert.ok(manager.restoredPayload.includes("op***@enterprise-example.test"));
  assert.ok(!manager.restoredPayload.includes(VALID_CN_ID));

  // Role 3: admin_compliance receives full original payload.
  const admin = engine.restorePayload({
    redactedPayload: redacted.redactedPayload,
    vaultId: redacted.vaultId,
    role: "admin_compliance",
    actorId: "dpo_hq_01",
    reason: "regulatory_audit"
  });
  assert.equal(admin.accessLevel, "full_restore");
  assert.equal(admin.restoredPayload, payload);
  assert.equal(engine.getAuditLog().length, 4);

  // Unauthorized role rejected.
  assert.throws(
    () =>
      engine.restorePayload({
        redactedPayload: redacted.redactedPayload,
        vaultId: redacted.vaultId,
        role: "external_guest"
      }),
    /Access denied/
  );
});

test("auditRegexGaps exposes both missed structured PII and false positives eliminated by ShareFence", () => {
  const engine = new ShareFenceEngine();
  const sample = {
    bom_sku: "BOM-13912345678",
    timestamp_ms: 1735430400000,
    invalid_order_ref: INVALID_CN_ID_CHECKSUM,
    recipient_name: "Chen Ming",
    delivery_address: "88 Century Avenue, Pudong, Shanghai",
    settlement_iban: VALID_IBAN,
    card_formatted: VALID_BANK_CARD
  };

  const diff = engine.auditRegexGaps(sample);
  assert.equal(diff.verdict, "NAIVE_REGEX_INSUFFICIENT");
  assert.ok(diff.missedByNaiveRegex.some((m) => m.type === "FIELD_NAME"));
  assert.ok(diff.missedByNaiveRegex.some((m) => m.type === "FIELD_ADDRESS"));
  assert.ok(diff.missedByNaiveRegex.some((m) => m.type === "IBAN"));
  assert.ok(diff.missedByNaiveRegex.some((m) => m.type === "BANK_CARD"));
  assert.ok(diff.falsePositivesCaughtByShareFence.length >= 2);
});

test("in-process MCP handler covers protocol lifecycle, resources, prompts, and error semantics", async () => {
  const { server } = createShareFenceServer();

  const init = await server.handleMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-03-26", clientInfo: { name: "unit-test", version: "1.0.0" } }
  });
  assert.equal(init.result.protocolVersion, "2025-03-26");
  assert.equal(init.result.serverInfo.name, "@nexusclaw/mcp-sharefence-pii");

  const notif = await server.handleMessage({
    jsonrpc: "2.0",
    method: "notifications/initialized"
  });
  assert.equal(notif, null);

  const tools = await server.handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.deepEqual(
    tools.result.tools.map((t) => t.name).sort(),
    ["audit_regex_gaps", "redact_payload", "restore_payload", "scan_pii"]
  );

  const resRead = await server.handleMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "resources/read",
    params: { uri: "sharefence://policy/default" }
  });
  const policy = JSON.parse(resRead.result.contents[0].text);
  assert.equal(policy.policyVersion, "sharefence-v1.0.0");

  const missingRes = await server.handleMessage({
    jsonrpc: "2.0",
    id: 4,
    method: "resources/read",
    params: { uri: "sharefence://policy/missing" }
  });
  assert.equal(missingRes.error.code, -32002);

  const prompt = await server.handleMessage({
    jsonrpc: "2.0",
    id: 5,
    method: "prompts/get",
    params: {
      name: "review_outbound_document",
      arguments: {
        documentTitle: "Q4 Regional Dealer Dispatch",
        targetAudience: "external_llm"
      }
    }
  });
  assert.equal(prompt.result.messages.length, 1);
  assert.ok(prompt.result.messages[0].content.text.includes("Q4 Regional Dealer Dispatch"));

  const badVaultCall = await server.handleMessage({
    jsonrpc: "2.0",
    id: 6,
    method: "tools/call",
    params: {
      name: "restore_payload",
      arguments: {
        redactedPayload: "[PII_PHONE_01]",
        vaultId: "sfv_nonexistent",
        role: "admin_compliance"
      }
    }
  });
  assert.equal(badVaultCall.result.isError, true);

  const unknownMethod = await server.handleMessage({
    jsonrpc: "2.0",
    id: 7,
    method: "nonexistent/method"
  });
  assert.equal(unknownMethod.error.code, -32601);
});

test("real spawned stdio JSON-RPC 2.0 round-trip executes end-to-end ShareFence MCP session", async () => {
  const { responses } = await runStdioSession([
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", clientInfo: { name: "stdio-e2e", version: "1.0.0" } }
    },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "ping" },
    { jsonrpc: "2.0", id: 3, method: "tools/list" },
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "redact_payload",
        arguments: {
          vaultId: "sfv_e2e_fixed",
          payload: `Installer contact ${VALID_CN_MOBILE}, ID ${VALID_CN_ID}, SKU BOM-13800138000`
        }
      }
    },
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "restore_payload",
        arguments: {
          vaultId: "sfv_e2e_fixed",
          role: "regional_manager",
          actorId: "mgr_e2e",
          redactedPayload: "Installer contact [PII_PHONE_01], ID [PII_CN_ID_01], SKU BOM-13800138000"
        }
      }
    },
    { jsonrpc: "2.0", id: 6, method: "resources/list" },
    { jsonrpc: "2.0", id: 7, method: "prompts/list" }
  ]);

  assert.equal(responses.length, 7);
  assert.equal(responses[0].result.serverInfo.name, "@nexusclaw/mcp-sharefence-pii");
  assert.deepEqual(responses[1].result, {});
  assert.equal(responses[2].result.tools.length, 4);

  const redactResult = JSON.parse(responses[3].result.content[0].text);
  assert.equal(responses[3].result.isError, false);
  assert.equal(redactResult.vaultId, "sfv_e2e_fixed");
  assert.ok(redactResult.redactedPayload.includes("[PII_PHONE_01]"));
  assert.ok(redactResult.redactedPayload.includes("BOM-13800138000"));

  const restoreResult = JSON.parse(responses[4].result.content[0].text);
  assert.equal(restoreResult.accessLevel, "partial_masked_restore");
  assert.ok(restoreResult.restoredPayload.includes("138****8000"));
  assert.ok(restoreResult.restoredPayload.includes("110105********0017"));

  assert.equal(responses[5].result.resources[0].uri, "sharefence://policy/default");
  assert.equal(responses[6].result.prompts[0].name, "review_outbound_document");
});
