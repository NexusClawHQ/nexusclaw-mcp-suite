import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  StructuredArchiveEngine,
  sanitizeArchiveText
} from "../src/archive-engine.mjs";
import { createStructuredArchiveServer } from "../src/server.mjs";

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

test("sanitizeArchiveText redacts raw PII while preserving enterprise BOM/SKU/timestamps", () => {
  const input =
    "Customer mobile 13812345678, ID 33020319950506123X, email ops@example.com, BOM-13912345678, ts=1735430400000";
  const res = sanitizeArchiveText(input);
  assert.equal(res.redactions.length, 3);
  assert.ok(res.sanitized.includes("[REDACTED_PHONE]"));
  assert.ok(res.sanitized.includes("[REDACTED_CN_ID]"));
  assert.ok(res.sanitized.includes("[REDACTED_EMAIL]"));
  assert.ok(res.sanitized.includes("BOM-13912345678"));
  assert.ok(res.sanitized.includes("1735430400000"));
});

test("archiveInteraction and linkDesignOrTicketArtifact build immutable SHA-256 hash-chained timelines", () => {
  const engine = new StructuredArchiveEngine({ seedDefaults: false });

  const e1 = engine.archiveInteraction({
    orgId: "ORG-FURN-01",
    storeOrRegionId: "ST-SH-01",
    customerId: "CUST-NEW-100",
    actorId: "adv_01",
    actorRole: "frontline_advisor",
    stage: "consultation",
    summary: "Initial consult; contact 13900001111 email lead@sample-furniture.example",
    attachments: [{ filename: "floorplan_raw.pdf", mimeType: "application/pdf", sizeBytes: 12000 }]
  });
  assert.equal(e1.version, 1);
  assert.equal(e1.sanitizedRedactionsCount, 2);
  assert.ok(!e1.sanitizedSummary.includes("13900001111"));
  assert.equal(e1.contentHash.length, 64);

  const a1 = engine.linkDesignOrTicketArtifact({
    orgId: "ORG-FURN-01",
    storeOrRegionId: "ST-SH-01",
    customerId: "CUST-NEW-100",
    actorId: "des_01",
    actorRole: "designer",
    artifactType: "vr_rendering_revision",
    title: "VR Design Rev 1",
    revision: "r1",
    uri: "archive-blob://org-furn-01/cust-new-100/vr-r1.glb",
    designOrderId: "ORD-DES-100",
    assignedDesignerId: "des_01",
    linkedInteractionVersion: 1
  });
  assert.equal(a1.timelineVersion, 2);
  assert.equal(a1.prevContentHash, e1.contentHash);

  const e2 = engine.archiveInteraction({
    orgId: "ORG-FURN-01",
    storeOrRegionId: "ST-SH-01",
    customerId: "CUST-NEW-100",
    actorId: "eng_01",
    actorRole: "after_sales_engineer",
    stage: "remote_video_triage",
    summary: "Remote video check confirmed hinge spacer BOM-SP-01 needed."
  });
  assert.equal(e2.version, 3);
  assert.equal(e2.prevContentHash, a1.artifactHash);

  const audit = engine.auditArchiveCompleteness({
    orgId: "ORG-FURN-01",
    customerId: "CUST-NEW-100",
    targetGate: "onsite_dispatch"
  });
  assert.equal(audit.chainIntegrity.valid, true);
  assert.equal(audit.chainIntegrity.checkedVersions, 3);
  assert.equal(audit.passed, false);
  assert.ok(audit.missingRequirements.includes("HAS_SPARE_PART_BOM"));
});

test("queryRoleArchive strictly isolates roles, stores, design assignments, and tenants", () => {
  const engine = new StructuredArchiveEngine();

  // 1. Same-store frontline_advisor allowed, sees consultation/floorplan_rec only, no commercial notes
  const advOwn = engine.queryRoleArchive({
    orgId: "ORG-FURN-01",
    requesterStoreOrRegionId: "ST-SH-01",
    requesterId: "adv_sh_01",
    requesterRole: "frontline_advisor",
    customerId: "CUST-CF-2026-001"
  });
  assert.equal(advOwn.decision, "ALLOW_SCOPED");
  assert.equal(advOwn.commercialNotesIncluded, false);
  assert.ok(advOwn.events.every((e) => ["consultation", "floorplan_rec"].includes(e.stage)));
  assert.ok(advOwn.hiddenStagesPresent.includes("vr_design"));
  assert.ok(advOwn.hiddenStagesPresent.includes("remote_video_triage"));

  // 2. Cross-store frontline_advisor -> ACCESS_DENIED
  const advCross = engine.queryRoleArchive({
    orgId: "ORG-FURN-01",
    requesterStoreOrRegionId: "ST-HZ-02",
    requesterId: "adv_hz_02",
    requesterRole: "frontline_advisor",
    customerId: "CUST-CF-2026-001"
  });
  assert.equal(advCross.decision, "ACCESS_DENIED");
  assert.equal(advCross.code, "ACCESS_DENIED");
  assert.equal(advCross.reason, "CROSS_STORE_ACCESS_BLOCKED");

  // 3. Unassigned designer in same store -> ACCESS_DENIED
  const desUnassigned = engine.queryRoleArchive({
    orgId: "ORG-FURN-01",
    requesterStoreOrRegionId: "ST-SH-01",
    requesterId: "des_sh_99",
    requesterRole: "designer",
    customerId: "CUST-CF-2026-001",
    assignedDesignOrderIds: ["ORD-DES-OTHER"]
  });
  assert.equal(desUnassigned.decision, "ACCESS_DENIED");
  assert.equal(desUnassigned.reason, "UNASSIGNED_DESIGN_ORDER");

  // 4. Assigned designer sees design stages & VR artifacts
  const desAssigned = engine.queryRoleArchive({
    orgId: "ORG-FURN-01",
    requesterStoreOrRegionId: "ST-SH-01",
    requesterId: "des_sh_07",
    requesterRole: "designer",
    customerId: "CUST-CF-2026-001"
  });
  assert.equal(desAssigned.decision, "ALLOW_SCOPED");
  assert.ok(desAssigned.events.some((e) => e.stage === "vr_design"));
  assert.ok(desAssigned.artifacts.some((a) => a.artifactType === "vr_rendering_revision"));
  assert.ok(!desAssigned.events.some((e) => e.stage === "remote_video_triage"));

  // 5. After-sales engineer sees full authorized technical timeline + design + triage + BOM, no commercial margin
  const engAuth = engine.queryRoleArchive({
    orgId: "ORG-FURN-01",
    requesterStoreOrRegionId: "ST-SH-01",
    requesterId: "eng_sh_03",
    requesterRole: "after_sales_engineer",
    customerId: "CUST-CF-2026-001"
  });
  assert.equal(engAuth.decision, "ALLOW_SCOPED");
  assert.equal(engAuth.commercialNotesIncluded, false);
  assert.ok(engAuth.events.some((e) => e.stage === "vr_design"));
  assert.ok(engAuth.events.some((e) => e.stage === "remote_video_triage"));
  assert.ok(engAuth.artifacts.some((a) => a.artifactType === "spare_part_bom"));

  // 6. Regional manager in parent region CN-EAST can inspect ST-SH-01 including commercial notes, but CN-SOUTH is denied
  const mgrEast = engine.queryRoleArchive({
    orgId: "ORG-FURN-01",
    requesterStoreOrRegionId: "CN-EAST",
    requesterId: "mgr_east_01",
    requesterRole: "regional_manager",
    customerId: "CUST-CF-2026-001"
  });
  assert.equal(mgrEast.decision, "ALLOW_SCOPED");
  assert.equal(mgrEast.commercialNotesIncluded, true);
  assert.ok(mgrEast.events.some((e) => typeof e.restrictedCommercialNotes === "string"));

  const mgrSouth = engine.queryRoleArchive({
    orgId: "ORG-FURN-01",
    requesterStoreOrRegionId: "CN-SOUTH",
    requesterId: "mgr_south_01",
    requesterRole: "regional_manager",
    customerId: "CUST-CF-2026-001"
  });
  assert.equal(mgrSouth.decision, "ACCESS_DENIED");
  assert.equal(mgrSouth.reason, "CROSS_REGION_ACCESS_BLOCKED");

  // 7. Cross-org tenant isolation
  const crossOrg = engine.queryRoleArchive({
    orgId: "ORG-MED-01",
    requesterStoreOrRegionId: "ST-SH-01",
    requesterId: "eng_med_01",
    requesterRole: "after_sales_engineer",
    customerId: "CUST-CF-2026-001"
  });
  assert.equal(crossOrg.decision, "ACCESS_DENIED");
  assert.equal(crossOrg.reason, "CROSS_ORG_ACCESS_BLOCKED");
});

test("auditArchiveCompleteness and exportHandoverDossier support JSON, Markdown, and gate enforcement", () => {
  const engine = new StructuredArchiveEngine();

  const completeAudit = engine.auditArchiveCompleteness({
    orgId: "ORG-FURN-01",
    customerId: "CUST-CF-2026-001",
    targetGate: "onsite_dispatch"
  });
  assert.equal(completeAudit.passed, true);
  assert.equal(completeAudit.completenessScorePct, 100);
  assert.equal(completeAudit.chainIntegrity.valid, true);

  const incompleteAudit = engine.auditArchiveCompleteness({
    orgId: "ORG-FURN-01",
    customerId: "CUST-CF-2026-002",
    targetGate: "onsite_dispatch"
  });
  assert.equal(incompleteAudit.passed, false);
  assert.ok(incompleteAudit.missingRequirements.length >= 2);

  const mdExport = engine.exportHandoverDossier({
    orgId: "ORG-FURN-01",
    requesterStoreOrRegionId: "ST-SH-01",
    requesterId: "eng_sh_03",
    requesterRole: "after_sales_engineer",
    customerId: "CUST-CF-2026-001",
    format: "markdown"
  });
  assert.equal(mdExport.decision, "ALLOW_SCOPED");
  assert.equal(mdExport.completenessPassed, true);
  assert.equal(mdExport.exportChecksumSha256.length, 64);
  assert.ok(mdExport.markdown.includes("Enterprise Handover Dossier: CUST-CF-2026-001"));
  assert.ok(mdExport.markdown.includes("spare_part_bom"));

  const deniedExport = engine.exportHandoverDossier({
    orgId: "ORG-FURN-01",
    requesterStoreOrRegionId: "ST-HZ-02",
    requesterId: "adv_hz_02",
    requesterRole: "frontline_advisor",
    customerId: "CUST-CF-2026-001",
    format: "json"
  });
  assert.equal(deniedExport.decision, "ACCESS_DENIED");
});

test("in-process MCP server exposes 5 tools, 3D schema resource, and summarize_customer_handover prompt", async () => {
  const { server } = createStructuredArchiveServer();

  const init = await server.handleMessage({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-06-18", clientInfo: { name: "unit-test", version: "1.0.0" } }
  });
  assert.equal(init.result.protocolVersion, "2025-06-18");
  assert.equal(init.result.serverInfo.name, "@nexusclaw/mcp-structured-archive");

  const toolsList = await server.handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  const toolNames = toolsList.result.tools.map((t) => t.name).sort();
  assert.deepEqual(toolNames, [
    "archive_interaction",
    "audit_archive_completeness",
    "export_handover_dossier",
    "link_design_or_ticket_artifact",
    "query_role_archive"
  ]);

  const resRead = await server.handleMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "resources/read",
    params: { uri: "archive://schema/3d-entity-model" }
  });
  const schema = JSON.parse(resRead.result.contents[0].text);
  assert.equal(schema.model, "NexusClaw 3D Enterprise Structured Archive");
  assert.ok(schema.liveStats.totalDossiers >= 3);

  const promptGet = await server.handleMessage({
    jsonrpc: "2.0",
    id: 4,
    method: "prompts/get",
    params: {
      name: "summarize_customer_handover",
      arguments: { customerId: "CUST-CF-2026-001", requesterRole: "after_sales_engineer" }
    }
  });
  assert.ok(promptGet.result.messages[0].content.text.includes("CUST-CF-2026-001"));
});

test("spawned stdio round-trip executes full MCP lifecycle and tool workflow cleanly", async () => {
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
        name: "archive_interaction",
        arguments: {
          orgId: "ORG-MED-01",
          storeOrRegionId: "CN-SOUTH",
          customerId: "CUST-MD-2026-009",
          actorId: "eng_south_05",
          actorRole: "after_sales_engineer",
          stage: "onsite_repair",
          summary: "Replaced MED-PD-407A module and recalibrated console; contact 13800138000 redacted."
        }
      }
    },
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "query_role_archive",
        arguments: {
          orgId: "ORG-MED-01",
          requesterStoreOrRegionId: "CN-EAST",
          requesterId: "adv_east_02",
          requesterRole: "frontline_advisor",
          customerId: "CUST-MD-2026-009"
        }
      }
    },
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "export_handover_dossier",
        arguments: {
          orgId: "ORG-MED-01",
          requesterStoreOrRegionId: "CN-SOUTH",
          requesterId: "eng_south_05",
          requesterRole: "after_sales_engineer",
          customerId: "CUST-MD-2026-009",
          format: "json"
        }
      }
    },
    { jsonrpc: "2.0", id: 6, method: "resources/list" },
    { jsonrpc: "2.0", id: 7, method: "prompts/list" }
  ]);

  assert.equal(stderr, "");
  assert.equal(responses.length, 7);
  assert.equal(responses[0].result.protocolVersion, "2025-03-26");
  assert.deepEqual(responses[1].result, {});

  const archived = JSON.parse(responses[2].result.content[0].text);
  assert.equal(archived.stage, "onsite_repair");
  assert.equal(archived.sanitizedRedactionsCount, 1);

  const denied = JSON.parse(responses[3].result.content[0].text);
  assert.equal(denied.decision, "ACCESS_DENIED");
  assert.equal(denied.reason, "CROSS_STORE_ACCESS_BLOCKED");

  const exported = JSON.parse(responses[4].result.content[0].text);
  assert.equal(exported.decision, "ALLOW_SCOPED");
  assert.equal(exported.dossier.completenessGate.passed, true);
  assert.ok(exported.dossier.timeline.some((item) => item.stageOrType === "onsite_repair"));

  assert.equal(responses[5].result.resources[0].uri, "archive://schema/3d-entity-model");
  assert.equal(responses[6].result.prompts[0].name, "summarize_customer_handover");
});
