import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  HitlWriteGateEngine,
  classifyWriteRisk,
  computeParamsHash
} from "../src/gate-engine.mjs";
import { createHitlWriteGateServer } from "../src/server.mjs";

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

test("classifyWriteRisk tiers low/medium/high/critical and fails closed on unknown actions", () => {
  assert.equal(classifyWriteRisk({ actionType: "update_note", params: { note: "ok" } }).riskLevel, "low");
  assert.equal(classifyWriteRisk({ actionType: "update_schedule", params: { date: "2026-12-30" } }).riskLevel, "medium");
  assert.equal(classifyWriteRisk({ actionType: "apply_discount", params: { discountPct: 8 } }).riskLevel, "high");
  assert.equal(classifyWriteRisk({ actionType: "apply_discount", params: { discountPct: 30 } }).riskLevel, "critical");
  assert.equal(classifyWriteRisk({ actionType: "delete_record", params: {} }).riskLevel, "critical");
  assert.equal(classifyWriteRisk({ actionType: "update_schedule", params: { affectedCount: 25 } }).riskLevel, "critical");
  assert.equal(classifyWriteRisk({ actionType: "mystery_write", params: {} }).riskLevel, "high");
});

test("computeParamsHash is canonical across object key order and detects single-digit mutations", () => {
  const h1 = computeParamsHash({
    actionType: "apply_discount",
    targetEntity: "production_order",
    targetId: "ORD-CF-2026-1001",
    params: { discountPct: 8, reason: "seasonal_promo", nested: { b: 2, a: 1 } }
  });
  const h2 = computeParamsHash({
    actionType: "apply_discount",
    targetEntity: "production_order",
    targetId: "ORD-CF-2026-1001",
    params: { nested: { a: 1, b: 2 }, reason: "seasonal_promo", discountPct: 8 }
  });
  const h3 = computeParamsHash({
    actionType: "apply_discount",
    targetEntity: "production_order",
    targetId: "ORD-CF-2026-1001",
    params: { discountPct: 9, reason: "seasonal_promo", nested: { a: 1, b: 2 } }
  });

  assert.equal(h1, h2);
  assert.notEqual(h1, h3);
});

test("full lifecycle: propose -> SoD check -> approve -> execute -> deterministic rollback -> valid hash chain", () => {
  const engine = new HitlWriteGateEngine();
  const initialBefore = engine.getEntityState("production_order", "ORD-CF-2026-1001");
  assert.equal(initialBefore.discountPct, 5);

  const proposal = engine.proposeWriteAction({
    actionType: "apply_discount",
    targetEntity: "production_order",
    targetId: "ORD-CF-2026-1001",
    params: { discountPct: 8, notes: "Approved Q4 East region cabinet bundle discount" },
    actorId: "agent_sales_east_01",
    justification: "Regional promotion alignment"
  });
  assert.equal(proposal.riskLevel, "high");
  assert.equal(proposal.status, "pending_approval");
  assert.equal(proposal.beforeState.discountPct, 5);

  // Unapproved execution must fail.
  assert.throws(
    () =>
      engine.executeApprovedAction({
        ticketId: proposal.ticketId,
        executorId: "worker_erp_01",
        params: { discountPct: 8, notes: "Approved Q4 East region cabinet bundle discount" }
      }),
    /expected 'approved'/
  );

  // Self-approval blocked by segregation of duties.
  assert.throws(
    () =>
      engine.decideApproval({
        ticketId: proposal.ticketId,
        approverId: "agent_sales_east_01",
        decision: "approve",
        comment: "self approving"
      }),
    /Segregation of duties/
  );

  // Independent human director approves.
  const approval = engine.decideApproval({
    ticketId: proposal.ticketId,
    approverId: "dir_east_09",
    approverRole: "regional_director",
    decision: "approve",
    comment: "Verified against Q4 rebate policy"
  });
  assert.equal(approval.status, "approved");

  // Valid execution succeeds even if keys are reordered (canonical hashing).
  const exec = engine.executeApprovedAction({
    ticketId: proposal.ticketId,
    executorId: "worker_erp_01",
    params: { notes: "Approved Q4 East region cabinet bundle discount", discountPct: 8 }
  });
  assert.equal(exec.status, "executed");
  assert.equal(exec.afterState.discountPct, 8);
  assert.equal(engine.getEntityState("production_order", "ORD-CF-2026-1001").discountPct, 8);

  // Deterministic 1-click rollback restores exact original snapshot.
  const rb = engine.rollbackAction({
    ticketId: proposal.ticketId,
    operatorId: "ops_lead_01",
    reason: "Customer cancelled add-on bundle"
  });
  assert.equal(rb.status, "rolled_back");
  assert.deepEqual(rb.restoredState, initialBefore);
  assert.deepEqual(engine.getEntityState("production_order", "ORD-CF-2026-1001"), initialBefore);

  const chainCheck = engine.verifyAuditChain();
  assert.equal(chainCheck.valid, true);
  assert.equal(chainCheck.brokenAtIndex, null);
  assert.ok(chainCheck.totalEntries >= 6);
});

test("blocks TOCTOU parameter tampering post-approval and detects audit chain tampering", () => {
  const engine = new HitlWriteGateEngine();
  const approvedParams = { rebatePct: 6, creditLimit: 200000 };

  const proposal = engine.proposeWriteAction({
    actionType: "change_dealer_quota",
    targetEntity: "dealer_quota",
    targetId: "QUOTA-MD-EAST-01",
    params: approvedParams,
    actorId: "agent_channel_02",
    justification: "Quarterly medical device dealer quota update"
  });

  engine.decideApproval({
    ticketId: proposal.ticketId,
    approverId: "vp_finance_01",
    decision: "approve",
    comment: "Approved 6% rebate"
  });

  // Malicious or drifting agent attempts to mutate rebatePct from 6 to 22 at execution time.
  assert.throws(
    () =>
      engine.executeApprovedAction({
        ticketId: proposal.ticketId,
        executorId: "worker_erp_02",
        params: { rebatePct: 22, creditLimit: 200000 }
      }),
    /TOCTOU parameter tampering detected/
  );

  // State remains untouched.
  assert.equal(engine.getEntityState("dealer_quota", "QUOTA-MD-EAST-01").rebatePct, 4);

  // Live audit chain stays intact and records the tamper block.
  const snapshot = engine.getAuditSnapshot();
  assert.equal(snapshot.chainIntegrity.valid, true);
  assert.ok(snapshot.latestEntries.some((e) => e.eventType === "TOCTOU_TAMPER_BLOCKED"));

  // Tampering a single field in an exported copy of the audit chain MUST fail verification.
  const tamperedCopy = JSON.parse(JSON.stringify(snapshot.latestEntries));
  tamperedCopy[1].details.comment = "Forged approval note";
  const tamperedResult = engine.verifyAuditChain(tamperedCopy);
  assert.equal(tamperedResult.valid, false);
  assert.equal(tamperedResult.brokenAtIndex, 1);
  assert.ok(tamperedResult.errors.length >= 1);
});

test("enforces TTL expiration and retry circuit breaker", () => {
  let now = Date.UTC(2026, 11, 29, 10, 0, 0);
  const engine = new HitlWriteGateEngine({ clock: () => now });

  // 1. TTL expiry test
  const expiring = engine.proposeWriteAction({
    actionType: "update_inventory",
    targetEntity: "production_order",
    targetId: "ORD-CF-2026-1001",
    params: { status: "in_production" },
    actorId: "agent_ops_01",
    ttlSeconds: 60
  });
  engine.decideApproval({
    ticketId: expiring.ticketId,
    approverId: "mgr_ops_02",
    decision: "approve"
  });
  now += 61 * 1000;
  assert.throws(
    () =>
      engine.executeApprovedAction({
        ticketId: expiring.ticketId,
        executorId: "worker_01",
        params: { status: "in_production" }
      }),
    /expired/
  );

  // 2. Retry circuit breaker test
  const retryTicket = engine.proposeWriteAction({
    actionType: "update_status",
    targetEntity: "erp_invoice",
    targetId: "INV-2026-8801",
    params: { status: "issued" },
    actorId: "agent_fin_01",
    maxRetries: 2
  });
  engine.decideApproval({
    ticketId: retryTicket.ticketId,
    approverId: "mgr_fin_02",
    decision: "approve"
  });

  // Failure 1 of 2
  assert.throws(
    () =>
      engine.executeApprovedAction({
        ticketId: retryTicket.ticketId,
        executorId: "worker_fin",
        params: { status: "issued" },
        simulateFailure: true
      }),
    /1\/2 retries used/
  );

  // Failure 2 of 2 trips circuit breaker
  assert.throws(
    () =>
      engine.executeApprovedAction({
        ticketId: retryTicket.ticketId,
        executorId: "worker_fin",
        params: { status: "issued" },
        simulateFailure: true
      }),
    /tripped retry circuit breaker/
  );

  // Subsequent call (even with simulateFailure=false) stays blocked by OPEN circuit breaker.
  assert.throws(
    () =>
      engine.executeApprovedAction({
        ticketId: retryTicket.ticketId,
        executorId: "worker_fin",
        params: { status: "issued" },
        simulateFailure: false
      }),
    /circuit breaker is OPEN/
  );

  assert.equal(engine.verifyAuditChain().valid, true);
});

test("in-process MCP handler exposes all 5 tools, audit resource, and approval brief prompt", async () => {
  const { server } = createHitlWriteGateServer();

  const tools = await server.handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  assert.deepEqual(
    tools.result.tools.map((t) => t.name).sort(),
    [
      "decide_approval",
      "execute_approved_action",
      "propose_write_action",
      "rollback_action",
      "verify_audit_chain"
    ]
  );

  const res = await server.handleMessage({
    jsonrpc: "2.0",
    id: 2,
    method: "resources/read",
    params: { uri: "hitlgate://audit/latest" }
  });
  const parsedRes = JSON.parse(res.result.contents[0].text);
  assert.equal(parsedRes.chainIntegrity.valid, true);

  const prompt = await server.handleMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "prompts/get",
    params: {
      name: "prepare_approval_brief",
      arguments: {
        ticketId: "hitl_demo_001",
        businessContext: "Adjust East region dealer credit limit for Q4 restocking"
      }
    }
  });
  assert.ok(prompt.result.messages[0].content.text.includes("hitl_demo_001"));
  assert.ok(prompt.result.messages[0].content.text.includes("TOCTOU"));
});

test("real spawned stdio JSON-RPC 2.0 round-trip verifies proposal, approval, TOCTOU block, execute, rollback, and audit chain", async () => {
  const child = spawn(process.execPath, [BIN_PATH], {
    stdio: ["pipe", "pipe", "pipe"]
  });

  const pending = new Map();
  let buffer = "";

  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    buffer += chunk;
    let nl = buffer.indexOf("\n");
    while (nl !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (line) {
        const msg = JSON.parse(line);
        const resolver = pending.get(msg.id);
        if (resolver) {
          pending.delete(msg.id);
          resolver(msg);
        }
      }
      nl = buffer.indexOf("\n");
    }
  });

  let nextId = 1;
  const sendRequest = (method, params) => {
    const id = nextId++;
    return new Promise((resolve) => {
      pending.set(id, resolve);
      child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  };

  try {
    const init = await sendRequest("initialize", {
      protocolVersion: "2025-03-26",
      clientInfo: { name: "hitl-e2e", version: "1.0.0" }
    });
    assert.equal(init.result.serverInfo.name, "@nexusclaw/mcp-hitl-write-gate");

    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);

    const ping = await sendRequest("ping", {});
    assert.deepEqual(ping.result, {});

    const propose = await sendRequest("tools/call", {
      name: "propose_write_action",
      arguments: {
        actionType: "apply_discount",
        targetEntity: "production_order",
        targetId: "ORD-CF-2026-1001",
        params: { discountPct: 7 },
        actorId: "agent_01",
        justification: "Year-end bundle"
      }
    });
    assert.equal(propose.result.isError, false);
    const proposalData = JSON.parse(propose.result.content[0].text);
    const ticketId = proposalData.ticketId;

    const approve = await sendRequest("tools/call", {
      name: "decide_approval",
      arguments: {
        ticketId,
        approverId: "human_director_01",
        decision: "approve",
        comment: "Approved 7%"
      }
    });
    assert.equal(approve.result.isError, false);

    // Attempt TOCTOU tamper over stdio -> must return isError: true
    const tamper = await sendRequest("tools/call", {
      name: "execute_approved_action",
      arguments: {
        ticketId,
        executorId: "exec_01",
        params: { discountPct: 25 }
      }
    });
    assert.equal(tamper.result.isError, true);
    assert.equal(JSON.parse(tamper.result.content[0].text).code, "TOCTOU_PARAMS_MISMATCH");

    // Legitimate execution over stdio succeeds
    const exec = await sendRequest("tools/call", {
      name: "execute_approved_action",
      arguments: {
        ticketId,
        executorId: "exec_01",
        params: { discountPct: 7 }
      }
    });
    assert.equal(exec.result.isError, false);
    assert.equal(JSON.parse(exec.result.content[0].text).afterState.discountPct, 7);

    // Deterministic rollback over stdio succeeds
    const rb = await sendRequest("tools/call", {
      name: "rollback_action",
      arguments: {
        ticketId,
        operatorId: "ops_01",
        reason: "Reverting test write"
      }
    });
    assert.equal(rb.result.isError, false);
    assert.equal(JSON.parse(rb.result.content[0].text).restoredState.discountPct, 5);

    // Verify full audit chain over stdio
    const verify = await sendRequest("tools/call", {
      name: "verify_audit_chain",
      arguments: {}
    });
    assert.equal(verify.result.isError, false);
    const verifyData = JSON.parse(verify.result.content[0].text);
    assert.equal(verifyData.valid, true);
    assert.equal(verifyData.totalEntries, 5);
  } finally {
    child.stdin.end();
    await new Promise((resolve) => child.once("close", resolve));
  }
});
