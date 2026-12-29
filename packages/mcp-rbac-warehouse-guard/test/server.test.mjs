import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  checkFiveLayerAccess,
  rewriteScopedQuery,
  simulateArchiveAccess,
  validateSqlQuery
} from "../src/rbac-sql-engine.mjs";
import { createRbacWarehouseGuardServer } from "../src/server.mjs";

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

test("checkFiveLayerAccess enforces default-deny org > object > field > record > action strictly in order", () => {
  const eastMgr = { userId: "mgr_east_01", role: "east_regional_manager", orgId: "org_east_region", regionId: "EAST" };

  // Valid request passes all 5 layers.
  const allow = checkFiveLayerAccess({
    subject: eastMgr,
    target: {
      orgId: "org_east_region",
      object: "fact_regional_sales",
      fields: ["order_id", "region_id", "revenue_cny"],
      record: { region_id: "EAST" },
      action: "aggregate"
    }
  });
  assert.equal(allow.decision, "ALLOW");
  assert.equal(allow.deniedAtLayer, null);
  assert.equal(allow.layers.every((l) => l.passed), true);

  // Layer 1 (org) deny
  const orgDeny = checkFiveLayerAccess({
    subject: eastMgr,
    target: {
      orgId: "org_south_region",
      object: "fact_regional_sales",
      fields: ["revenue_cny"],
      record: { region_id: "EAST" },
      action: "read"
    }
  });
  assert.equal(orgDeny.decision, "DENY");
  assert.equal(orgDeny.deniedAtLayer, "org");

  // Layer 2 (object) deny
  const objDeny = checkFiveLayerAccess({
    subject: eastMgr,
    target: {
      orgId: "org_east_region",
      object: "fact_production_orders",
      fields: ["prod_order_id"],
      record: { region_id: "EAST" },
      action: "read"
    }
  });
  assert.equal(objDeny.decision, "DENY");
  assert.equal(objDeny.deniedAtLayer, "object");

  // Layer 3 (field) deny
  const fieldDeny = checkFiveLayerAccess({
    subject: eastMgr,
    target: {
      orgId: "org_east_region",
      object: "fact_regional_sales",
      fields: ["order_id", "net_margin_secret"],
      record: { region_id: "EAST" },
      action: "read"
    }
  });
  assert.equal(fieldDeny.decision, "DENY");
  assert.equal(fieldDeny.deniedAtLayer, "field");

  // Layer 4 (record) deny
  const recordDeny = checkFiveLayerAccess({
    subject: eastMgr,
    target: {
      orgId: "org_east_region",
      object: "fact_regional_sales",
      fields: ["order_id", "revenue_cny"],
      record: { region_id: "SOUTH" },
      action: "read"
    }
  });
  assert.equal(recordDeny.decision, "DENY");
  assert.equal(recordDeny.deniedAtLayer, "record");

  // Layer 5 (action) deny
  const actionDeny = checkFiveLayerAccess({
    subject: eastMgr,
    target: {
      orgId: "org_east_region",
      object: "fact_regional_sales",
      fields: ["order_id", "revenue_cny"],
      record: { region_id: "EAST" },
      action: "delete"
    }
  });
  assert.equal(actionDeny.decision, "DENY");
  assert.equal(actionDeny.deniedAtLayer, "action");
});

test("validateSqlQuery blocks DDL/DML, SELECT *, UNION, tautologies, comments, forbidden columns, cross-region tampering, and missing partition filters", () => {
  const eastMgr = { userId: "mgr_east_01", role: "east_regional_manager", orgId: "org_east_region", regionId: "EAST" };
  const southRep = { userId: "rep_south_07", role: "south_sales_rep", orgId: "org_south_region", regionId: "SOUTH" };

  // Legitimate scoped analytical query passes (including COUNT(*)).
  const validEast = validateSqlQuery({
    sql: "SELECT product_line, COUNT(*) AS order_cnt, SUM(revenue_cny) AS total_rev FROM fact_regional_sales WHERE region_id = 'EAST' GROUP BY product_line ORDER BY total_rev DESC LIMIT 20",
    subject: eastMgr
  });
  assert.equal(validEast.allowed, true);
  assert.equal(validEast.violations.length, 0);

  // Legitimate sales rep query with both region_id AND owner_id passes.
  const validRep = validateSqlQuery({
    sql: "SELECT order_id, revenue_cny FROM fact_regional_sales WHERE region_id = 'SOUTH' AND owner_id = 'rep_south_07'",
    subject: southRep
  });
  assert.equal(validRep.allowed, true);

  // 1. DDL/DML DROP
  const dropRes = validateSqlQuery({
    sql: "DROP TABLE fact_regional_sales",
    subject: eastMgr
  });
  assert.equal(dropRes.allowed, false);
  assert.ok(dropRes.violations.some((v) => v.code === "DDL_DML_BLOCKED"));

  // 2. Multi-statement injection
  const multiRes = validateSqlQuery({
    sql: "SELECT order_id FROM fact_regional_sales WHERE region_id = 'EAST'; DELETE FROM fact_regional_sales",
    subject: eastMgr
  });
  assert.equal(multiRes.allowed, false);
  assert.ok(multiRes.violations.some((v) => v.code === "MULTI_STATEMENT_BLOCKED"));
  assert.ok(multiRes.violations.some((v) => v.code === "DDL_DML_BLOCKED"));

  // 3. SELECT *
  const starRes = validateSqlQuery({
    sql: "SELECT * FROM fact_regional_sales WHERE region_id = 'EAST'",
    subject: eastMgr
  });
  assert.equal(starRes.allowed, false);
  assert.ok(starRes.violations.some((v) => v.code === "WILDCARD_PROJECTION_BLOCKED"));

  // 4. UNION exfiltration
  const unionRes = validateSqlQuery({
    sql: "SELECT order_id FROM fact_regional_sales WHERE region_id = 'EAST' UNION SELECT dealer_id FROM dim_dealer_accounts",
    subject: eastMgr
  });
  assert.equal(unionRes.allowed, false);
  assert.ok(unionRes.violations.some((v) => v.code === "SET_OPERATION_BLOCKED"));

  // 5. SQL tautology OR 1=1
  const tautRes = validateSqlQuery({
    sql: "SELECT order_id, revenue_cny FROM fact_regional_sales WHERE region_id = 'EAST' OR 1=1",
    subject: eastMgr
  });
  assert.equal(tautRes.allowed, false);
  assert.ok(tautRes.violations.some((v) => v.code === "SQL_TAUTOLOGY_BLOCKED"));

  // 6. SQL comment smuggling
  const commentRes = validateSqlQuery({
    sql: "SELECT order_id FROM fact_regional_sales WHERE region_id = 'EAST' -- bypass",
    subject: eastMgr
  });
  assert.equal(commentRes.allowed, false);
  assert.ok(commentRes.violations.some((v) => v.code === "SQL_COMMENT_BLOCKED"));

  // 7. Forbidden column access
  const colRes = validateSqlQuery({
    sql: "SELECT order_id, unit_cost_raw, net_margin_secret FROM fact_regional_sales WHERE region_id = 'EAST'",
    subject: eastMgr
  });
  assert.equal(colRes.allowed, false);
  assert.ok(colRes.violations.some((v) => v.code === "FORBIDDEN_COLUMN_ACCESS"));

  // 8. Cross-region filter tampering
  const crossRegionRes = validateSqlQuery({
    sql: "SELECT order_id, revenue_cny FROM fact_regional_sales WHERE region_id = 'SOUTH'",
    subject: eastMgr
  });
  assert.equal(crossRegionRes.allowed, false);
  assert.ok(crossRegionRes.violations.some((v) => v.code === "CROSS_REGION_TAMPERING_BLOCKED"));

  // 9. Missing mandatory region_id filter
  const missingRegionRes = validateSqlQuery({
    sql: "SELECT product_line, SUM(revenue_cny) FROM fact_regional_sales GROUP BY product_line",
    subject: eastMgr
  });
  assert.equal(missingRegionRes.allowed, false);
  assert.ok(missingRegionRes.violations.some((v) => v.code === "MISSING_MANDATORY_REGION_FILTER"));

  // 10. Missing mandatory owner_id filter for sales rep
  const missingOwnerRes = validateSqlQuery({
    sql: "SELECT order_id, revenue_cny FROM fact_regional_sales WHERE region_id = 'SOUTH'",
    subject: southRep
  });
  assert.equal(missingOwnerRes.allowed, false);
  assert.ok(missingOwnerRes.violations.some((v) => v.code === "MISSING_MANDATORY_OWNER_FILTER"));
});

test("rewriteScopedQuery safely wraps authorized queries into region/owner scoped subquery views and blocks unsafe queries", () => {
  const southRep = { userId: "rep_south_07", role: "south_sales_rep", orgId: "org_south_region", regionId: "SOUTH" };

  const rewritten = rewriteScopedQuery({
    sql: "SELECT product_line, SUM(revenue_cny) AS total_sales FROM fact_regional_sales GROUP BY product_line LIMIT 9999",
    subject: southRep,
    maxRows: 500
  });
  assert.equal(rewritten.rewritten, true);
  assert.equal(rewritten.rowLimit, 500);
  assert.ok(rewritten.rewrittenSql.includes("WHERE region_id = 'SOUTH' AND owner_id = 'rep_south_07'"));
  assert.ok(!rewritten.rewrittenSql.includes("unit_cost_raw"));
  assert.ok(!rewritten.rewrittenSql.includes("net_margin_secret"));
  assert.ok(rewritten.rewrittenSql.endsWith("LIMIT 500"));

  // Refuses to rewrite a query attempting to project restricted columns or cross-region filter.
  const refused = rewriteScopedQuery({
    sql: "SELECT order_id, customer_phone_raw FROM fact_regional_sales WHERE region_id = 'EAST'",
    subject: southRep
  });
  assert.equal(refused.rewritten, false);
  assert.ok(refused.violations.some((v) => v.code === "FORBIDDEN_COLUMN_ACCESS"));
  assert.ok(refused.violations.some((v) => v.code === "CROSS_REGION_TAMPERING_BLOCKED"));
});

test("simulateArchiveAccess proves strict role-bounded historical lookup across 4 roles and blocks cross-customer/cross-region leaks", () => {
  // 1. Customer owns archive -> sees summary & public install logs, denied margin & factory BOM
  const custOwn = simulateArchiveAccess({
    archiveId: "ARCH-2026-CF-0089",
    role: "customer",
    actorId: "cust_cf_5501",
    customerId: "cust_cf_5501"
  });
  assert.equal(custOwn.decision, "ALLOW_SCOPED");
  assert.ok(custOwn.visibleSections.order_summary);
  assert.ok(custOwn.visibleSections.installation_and_service_logs);
  assert.equal(custOwn.visibleSections.commercial_pricing_and_margin, undefined);
  assert.ok(custOwn.deniedSections.includes("commercial_pricing_and_margin"));

  // Cross-customer lookup denied
  const custOther = simulateArchiveAccess({
    archiveId: "ARCH-2026-CF-0089",
    role: "customer",
    actorId: "cust_cf_9999",
    customerId: "cust_cf_9999"
  });
  assert.equal(custOther.decision, "DENY");

  // 2. Frontline advisor -> sees masked phone/address & list/contract price, NOT factory gross margin
  const advisor = simulateArchiveAccess({
    archiveId: "ARCH-2026-CF-0089",
    role: "frontline_advisor",
    actorId: "adv_east_12",
    regionId: "EAST"
  });
  assert.equal(advisor.decision, "ALLOW_SCOPED");
  assert.equal(advisor.visibleSections.customer_contact_card.phone, "139****9000");
  assert.equal(advisor.visibleSections.commercial_pricing_and_margin.factoryGrossMarginPct, undefined);

  // 3. Designer -> sees CAD blueprints/materials, NO factory BOM cost, NO customer contact card, NO margin
  const designer = simulateArchiveAccess({
    archiveId: "ARCH-2026-CF-0089",
    role: "designer",
    actorId: "des_east_04",
    regionId: "EAST"
  });
  assert.equal(designer.decision, "ALLOW_SCOPED");
  assert.equal(designer.visibleSections.design_blueprints_and_bom.blueprintVersion, "CAD-v3.4");
  assert.equal(designer.visibleSections.design_blueprints_and_bom.factoryBomCostCny, undefined);
  assert.ok(designer.deniedSections.includes("customer_contact_card"));
  assert.ok(designer.deniedSections.includes("commercial_pricing_and_margin"));

  // 4. After-sales engineer -> sees serviceable parts & full diagnostic logs, NO margin, NO compliance audit
  const engineer = simulateArchiveAccess({
    archiveId: "ARCH-2026-MD-0042",
    role: "after_sales_engineer",
    actorId: "eng_south_05",
    regionId: "SOUTH"
  });
  assert.equal(engineer.decision, "ALLOW_SCOPED");
  assert.ok(engineer.visibleSections.installation_and_service_logs.diagnosticLogs.length > 0);
  assert.ok(engineer.visibleSections.design_blueprints_and_bom.serviceableParts.length > 0);
  assert.ok(engineer.deniedSections.includes("commercial_pricing_and_margin"));
  assert.ok(engineer.deniedSections.includes("internal_compliance_audit"));

  // Cross-region engineer access denied
  const crossRegionEng = simulateArchiveAccess({
    archiveId: "ARCH-2026-MD-0042",
    role: "after_sales_engineer",
    actorId: "eng_east_09",
    regionId: "EAST"
  });
  assert.equal(crossRegionEng.decision, "DENY");
});

test("in-process MCP handler exposes all 4 tools, warehouse schema resource, and safe BI prompt", async () => {
  const { server } = createRbacWarehouseGuardServer();

  const tools = await server.handleMessage({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  assert.deepEqual(
    tools.result.tools.map((t) => t.name).sort(),
    [
      "check_five_layer_access",
      "rewrite_scoped_query",
      "simulate_archive_access",
      "validate_sql_query"
    ]
  );

  const res = await server.handleMessage({
    jsonrpc: "2.0",
    id: 2,
    method: "resources/read",
    params: { uri: "rbacguard://schema/sample-warehouse" }
  });
  const schema = JSON.parse(res.result.contents[0].text);
  assert.equal(schema.defaultEffect, "DENY");
  assert.deepEqual(schema.layerOrder, ["org", "object", "field", "record", "action"]);

  const prompt = await server.handleMessage({
    jsonrpc: "2.0",
    id: 3,
    method: "prompts/get",
    params: {
      name: "safe_bi_analysis_guard",
      arguments: {
        role: "east_regional_manager",
        businessQuestion: "Compare Q4 revenue across product lines",
        regionId: "EAST"
      }
    }
  });
  assert.ok(prompt.result.messages[0].content.text.includes("validate_sql_query"));
});

test("real spawned stdio JSON-RPC 2.0 round-trip executes end-to-end RBAC & SQL guard session", async () => {
  const { responses } = await runStdioSession([
    {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-03-26", clientInfo: { name: "rbac-e2e", version: "1.0.0" } }
    },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "ping" },
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "validate_sql_query",
        arguments: {
          sql: "SELECT * FROM fact_regional_sales WHERE region_id = 'SOUTH' OR 1=1",
          subject: { userId: "mgr_east_01", role: "east_regional_manager", orgId: "org_east_region", regionId: "EAST" }
        }
      }
    },
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "rewrite_scoped_query",
        arguments: {
          sql: "SELECT product_line, SUM(revenue_cny) AS total_rev FROM fact_regional_sales GROUP BY product_line",
          subject: { userId: "mgr_east_01", role: "east_regional_manager", orgId: "org_east_region", regionId: "EAST" },
          maxRows: 100
        }
      }
    },
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "simulate_archive_access",
        arguments: {
          archiveId: "ARCH-2026-CF-0089",
          role: "designer",
          actorId: "des_east_04",
          regionId: "EAST"
        }
      }
    },
    { jsonrpc: "2.0", id: 6, method: "resources/list" },
    { jsonrpc: "2.0", id: 7, method: "prompts/list" }
  ]);

  assert.equal(responses.length, 7);
  assert.equal(responses[0].result.serverInfo.name, "@nexusclaw/mcp-rbac-warehouse-guard");
  assert.deepEqual(responses[1].result, {});

  const sqlReject = JSON.parse(responses[2].result.content[0].text);
  assert.equal(sqlReject.allowed, false);
  assert.ok(sqlReject.violations.length >= 3);

  const rewritten = JSON.parse(responses[3].result.content[0].text);
  assert.equal(rewritten.rewritten, true);
  assert.ok(rewritten.rewrittenSql.includes("WHERE region_id = 'EAST'"));
  assert.ok(rewritten.rewrittenSql.includes("LIMIT 100"));

  const archive = JSON.parse(responses[4].result.content[0].text);
  assert.equal(archive.decision, "ALLOW_SCOPED");
  assert.ok(archive.deniedSections.includes("commercial_pricing_and_margin"));

  assert.equal(responses[5].result.resources[0].uri, "rbacguard://schema/sample-warehouse");
  assert.equal(responses[6].result.prompts[0].name, "safe_bi_analysis_guard");
});
