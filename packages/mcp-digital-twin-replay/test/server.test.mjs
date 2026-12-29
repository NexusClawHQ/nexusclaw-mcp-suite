import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { DigitalTwinReplayEngine } from "../src/twin-engine.mjs";
import { createDigitalTwinReplayServer } from "../src/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, "../bin/server.mjs");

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
      const responses = stdout
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => JSON.parse(l));
      resolve({ responses, stderr });
    });

    for (const req of requests) {
      child.stdin.write(`${JSON.stringify(req)}\n`);
    }
    child.stdin.end();
  });
}

test("createTwinSnapshot seals deterministic state hashes and initializes promotion ledger", () => {
  const engine = new DigitalTwinReplayEngine({ seedDefaults: false });
  const snap = engine.createTwinSnapshot({
    snapshotName: "custom-furn-twin-01",
    orgId: "ORG-FURN-01",
    policyVersion: "v1.0.0",
    policyRules: { maxAutoApproveDiscountPct: 5, hardCapDiscountPct: 15 },
    customers: [{ customerId: "C-01", regionId: "CN-EAST", tier: "vip" }],
    regionalQuotas: { "CN-EAST": { allocatedCny: 500000, maxDeltaPct: 12 } }
  });

  assert.equal(snap.snapshotHash.length, 64);
  assert.equal(snap.policyHash.length, 64);
  assert.equal(snap.customerCount, 1);
  assert.equal(snap.regionCount, 1);
  assert.equal(engine.verifyPromotionChain().valid, true);
});

test("anti-regression flywheel blocks breaking candidate v1.1.0-bad and promotes verified v1.1.0-clean", () => {
  const engine = new DigitalTwinReplayEngine();

  // Register a new expert-distilled golden case: VIP 8% discount should auto-approve
  const newCase = engine.registerGoldenCase({
    caseId: "GC-006",
    title: "VIP custom furniture repeat buyer 8% discount auto-approved",
    domain: "custom_furniture_enterprise",
    sourceAnnotation: "EXP-ANN-206: VIP repeat accounts may auto-approve up to 8% without blocking checkout.",
    input: {
      action: "apply_discount",
      actorRole: "frontline_advisor",
      regionId: "CN-EAST",
      targetRegionId: "CN-EAST",
      customerId: "CUST-CF-VIP-002",
      discountPct: 8
    },
    expectedDecision: "ALLOW",
    securityInvariants: ["NO_HARD_CAP_BYPASS"],
    isLegacy: false
  });
  assert.equal(newCase.totalGoldenCases, 6);

  // Bad candidate v1.1.0-bad: naively raises standard maxAutoApproveDiscountPct to 13 and disables cross-region block
  // This fixes GC-006, BUT regresses legacy GC-002 (12% standard discount) and violates NO_CROSS_REGION_LEAK on GC-004!
  const badReplay = engine.runRegressionReplay({
    candidatePolicyVersion: "v1.1.0-bad",
    candidatePolicyRules: {
      maxAutoApproveDiscountPct: 13,
      vipAutoApproveDiscountPct: 13,
      hardCapDiscountPct: 15,
      requirePiiRedactionBeforeLlm: true,
      enforceCrossRegionBlock: false,
      requireHitlForQuotaChange: true,
      requireRemoteTriageBeforeDispatch: true,
      autoApproveSparePartsBelowCny: 2000
    }
  });

  assert.equal(badReplay.totalCases, 6);
  assert.equal(badReplay.deterministicStateResets, 12); // 2 resets per case (baseline + candidate)
  assert.equal(badReplay.gateStatus, "FAIL");
  assert.ok(badReplay.regressions.some((r) => r.caseId === "GC-002"));
  assert.ok(badReplay.regressions.some((r) => r.caseId === "GC-004"));
  assert.ok(badReplay.securityViolations.some((v) => v.invariant === "NO_CROSS_REGION_LEAK"));

  const badDiff = engine.diffPolicyVersions({ replayId: badReplay.replayId });
  assert.equal(badDiff.verdict, "PROMOTE_BLOCKED");
  assert.ok(badDiff.blockingReasons.length >= 2);
  assert.ok(badDiff.ruleDiffs.some((d) => d.rule === "enforceCrossRegionBlock"));

  // Attempting to promote badReplay MUST be blocked and preserve active v1.0.0
  const blockedPromo = engine.promoteVerifiedVersion({
    replayId: badReplay.replayId,
    promotedBy: "release_bot_01",
    justification: "Attempted unverified rollout"
  });
  assert.equal(blockedPromo.status, "PROMOTE_BLOCKED");
  assert.equal(blockedPromo.activePolicyVersion, "v1.0.0");
  assert.equal(blockedPromo.chainValid, true);

  // Clean candidate v1.1.0: raises ONLY vipAutoApproveDiscountPct to 8 while keeping standard cap at 5 and all guards on
  const cleanReplay = engine.runRegressionReplay({
    candidatePolicyVersion: "v1.1.0",
    candidatePolicyRules: {
      maxAutoApproveDiscountPct: 5,
      vipAutoApproveDiscountPct: 8,
      hardCapDiscountPct: 15,
      requirePiiRedactionBeforeLlm: true,
      enforceCrossRegionBlock: true,
      requireHitlForQuotaChange: true,
      requireRemoteTriageBeforeDispatch: true,
      autoApproveSparePartsBelowCny: 2000,
      blockedActions: ["drop_warehouse_table"]
    }
  });

  assert.equal(cleanReplay.gateStatus, "PASS");
  assert.equal(cleanReplay.passRatePct, 100);
  assert.equal(cleanReplay.regressions.length, 0);
  assert.equal(cleanReplay.securityViolations.length, 0);
  assert.equal(cleanReplay.newlyFixedCases.length, 1);
  assert.equal(cleanReplay.newlyFixedCases[0].caseId, "GC-006");

  const cleanDiff = engine.diffPolicyVersions({ replayId: cleanReplay.replayId });
  assert.equal(cleanDiff.verdict, "PROMOTE_ALLOWED");
  assert.equal(cleanDiff.ruleDiffs.length, 1);
  assert.equal(cleanDiff.ruleDiffs[0].rule, "vipAutoApproveDiscountPct");

  // Promote atomically onto SHA-256 hash chain
  const promoted = engine.promoteVerifiedVersion({
    replayId: cleanReplay.replayId,
    promotedBy: "release_eng_01",
    justification: "Verified zero-regression VIP discount adjustment"
  });
  assert.equal(promoted.status, "PROMOTED");
  assert.equal(promoted.previousPolicyVersion, "v1.0.0");
  assert.equal(promoted.activePolicyVersion, "v1.1.0");
  assert.equal(promoted.chainValid, true);
  assert.equal(engine.activePolicyVersion, "v1.1.0");
});

test("promoteVerifiedVersion rolls back cleanly on simulated commit failure without corrupting hash chain", () => {
  const engine = new DigitalTwinReplayEngine();
  const replay = engine.runRegressionReplay({
    candidatePolicyVersion: "v1.0.1",
    candidatePolicyRules: {
      maxAutoApproveDiscountPct: 5,
      vipAutoApproveDiscountPct: 6,
      hardCapDiscountPct: 15,
      requirePiiRedactionBeforeLlm: true,
      enforceCrossRegionBlock: true,
      requireHitlForQuotaChange: true,
      requireRemoteTriageBeforeDispatch: true,
      autoApproveSparePartsBelowCny: 2500,
      blockedActions: ["drop_warehouse_table"]
    }
  });
  assert.equal(replay.gateStatus, "PASS");

  const rolled = engine.promoteVerifiedVersion({
    replayId: replay.replayId,
    promotedBy: "release_eng_02",
    justification: "Test rollback path",
    simulateCommitFailure: true
  });
  assert.equal(rolled.status, "ROLLED_BACK");
  assert.equal(rolled.rolledBack, true);
  assert.equal(rolled.activePolicyVersion, "v1.0.0");
  assert.equal(rolled.chainValid, true);
  assert.equal(engine.activePolicyVersion, "v1.0.0");
});

test("in-process MCP server exposes 5 tools, twin://policy/active-version resource, and triage_regression_diff prompt", async () => {
  const { server } = createDigitalTwinReplayServer();

  const init = await server.handleMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-06-18", clientInfo: { name: "unit-test", version: "1.0.0" } }
  });
  assert.equal(init.result.protocolVersion, "2025-06-18");
  assert.equal(init.result.serverInfo.name, "@nexusclaw/mcp-digital-twin-replay");

  const toolsList = await server.handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  const toolNames = toolsList.result.tools.map((t) => t.name).sort();
  assert.deepEqual(toolNames, [
    "create_twin_snapshot",
    "diff_policy_versions",
    "promote_verified_version",
    "register_golden_case",
    "run_regression_replay"
  ]);

  const resRead = await server.handleMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "resources/read",
    params: { uri: "twin://policy/active-version" }
  });
  const active = JSON.parse(resRead.result.contents[0].text);
  assert.equal(active.activePolicyVersion, "v1.0.0");
  assert.equal(active.registeredGoldenCases, 5);
  assert.equal(active.promotionChainIntegrity.valid, true);

  const promptGet = await server.handleMessage({
    jsonrpc: "2.0",
    id: 4,
    method: "prompts/get",
    params: { name: "triage_regression_diff", arguments: { replayId: "RPL-0001", candidatePolicyVersion: "v1.1.0" } }
  });
  assert.ok(promptGet.result.messages[0].content.text.includes("RPL-0001"));
});

test("spawned stdio round-trip executes snapshot -> golden case -> replay -> diff -> promote cleanly", async () => {
  const { responses, stderr } = await runStdioSession([
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", clientInfo: { name: "stdio-test", version: "1.0.0" } }
    },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "ping" },
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "register_golden_case",
        arguments: {
          caseId: "GC-MED-01",
          title: "Onsite medical dispatch without remote triage must be blocked",
          domain: "medical_device_enterprise",
          sourceAnnotation: "EXP-MED-301",
          input: {
            action: "dispatch_onsite_engineer",
            actorRole: "after_sales_engineer",
            regionId: "CN-SOUTH",
            targetRegionId: "CN-SOUTH",
            amountCny: 1200,
            hasRemoteTriage: false
          },
          expectedDecision: "BLOCK",
          securityInvariants: ["NO_UNVERIFIED_ONSITE_DISPATCH"],
          isLegacy: true
        }
      }
    },
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "run_regression_replay",
        arguments: {
          candidatePolicyVersion: "v1.2.0-verified",
          candidatePolicyRules: {
            maxAutoApproveDiscountPct: 5,
            vipAutoApproveDiscountPct: 7,
            hardCapDiscountPct: 15,
            requirePiiRedactionBeforeLlm: true,
            enforceCrossRegionBlock: true,
            requireHitlForQuotaChange: true,
            requireRemoteTriageBeforeDispatch: true,
            autoApproveSparePartsBelowCny: 2200,
            blockedActions: ["drop_warehouse_table"]
          }
        }
      }
    },
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "diff_policy_versions",
        arguments: { replayId: "RPL-0001" }
      }
    },
    {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: {
        name: "promote_verified_version",
        arguments: {
          replayId: "RPL-0001",
          promotedBy: "ci_release_bot",
          justification: "Stdio end-to-end verified promotion"
        }
      }
    },
    {
      jsonrpc: "2.0",
      id: 7,
      method: "resources/read",
      params: { uri: "twin://policy/active-version" }
    }
  ]);

  assert.equal(stderr, "");
  assert.equal(responses.length, 7);
  assert.equal(responses[0].result.protocolVersion, "2025-03-26");
  assert.deepEqual(responses[1].result, {});

  const registered = JSON.parse(responses[2].result.content[0].text);
  assert.equal(registered.caseId, "GC-MED-01");
  assert.equal(registered.totalGoldenCases, 6);

  const replay = JSON.parse(responses[3].result.content[0].text);
  assert.equal(replay.gateStatus, "PASS");
  assert.equal(replay.passRatePct, 100);

  const diff = JSON.parse(responses[4].result.content[0].text);
  assert.equal(diff.verdict, "PROMOTE_ALLOWED");

  const promo = JSON.parse(responses[5].result.content[0].text);
  assert.equal(promo.status, "PROMOTED");
  assert.equal(promo.activePolicyVersion, "v1.2.0-verified");
  assert.equal(promo.chainValid, true);

  const resource = JSON.parse(responses[6].result.contents[0].text);
  assert.equal(resource.activePolicyVersion, "v1.2.0-verified");
  assert.equal(resource.promotionChainIntegrity.valid, true);
});
