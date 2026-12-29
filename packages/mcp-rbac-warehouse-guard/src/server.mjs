import { McpServer } from "./protocol.mjs";
import {
  WAREHOUSE_SCHEMA,
  checkFiveLayerAccess,
  rewriteScopedQuery,
  simulateArchiveAccess,
  validateSqlQuery
} from "./rbac-sql-engine.mjs";

export const SERVER_NAME = "@nexusclaw/mcp-rbac-warehouse-guard";
export const SERVER_VERSION = "1.0.0";

export function createRbacWarehouseGuardServer() {
  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
    instructions:
      "NexusClaw 5-layer RBAC & Warehouse SQL Guard. Always evaluate permissions with check_five_layer_access, validate analytical SQL via validate_sql_query, and wrap read-only queries with rewrite_scoped_query before dispatching to a data warehouse."
  });

  server.registerTool({
    name: "check_five_layer_access",
    description:
      "Evaluates default-deny 5-layer enterprise access control strictly in order (org > object > field > record > action) and returns an explainable per-layer allow/deny decision trace.",
    inputSchema: {
      type: "object",
      properties: {
        subject: {
          type: "object",
          description: "Calling principal context: { userId, role, orgId, regionId }."
        },
        target: {
          type: "object",
          description: "Target resource access request: { orgId, object, fields, record, action }."
        }
      },
      required: ["subject", "target"]
    },
    handler: async ({ subject, target }) => checkFiveLayerAccess({ subject, target })
  });

  server.registerTool({
    name: "validate_sql_query",
    description:
      "Lexical and structural SQL guardrail blocking DDL/DML (DROP/DELETE/UPDATE/INSERT), SELECT *, UNION, SQL tautologies (OR 1=1), comments, cross-region filter tampering, forbidden columns, and missing mandatory region/owner partition filters.",
    inputSchema: {
      type: "object",
      properties: {
        sql: {
          type: "string",
          description: "Candidate analytical SQL statement to validate."
        },
        subject: {
          type: "object",
          description: "Calling principal context: { userId, role, orgId, regionId }."
        },
        requireExplicitScope: {
          type: "boolean",
          description: "When true (default), requires explicit WHERE region_id / owner_id filters for scoped roles."
        }
      },
      required: ["sql", "subject"]
    },
    handler: async ({ sql, subject, requireExplicitScope = true }) =>
      validateSqlQuery({ sql, subject, requireExplicitScope })
  });

  server.registerTool({
    name: "rewrite_scoped_query",
    description:
      "Validates a read-only analytics query against structural and column guardrails, then rewrites authorized table references into role-bound, column-projected, region/owner-scoped inline subquery views with a deterministic LIMIT cap.",
    inputSchema: {
      type: "object",
      properties: {
        sql: {
          type: "string",
          description: "Candidate read-only SELECT query to validate and rewrite."
        },
        subject: {
          type: "object",
          description: "Calling principal context: { userId, role, orgId, regionId }."
        },
        maxRows: {
          type: "integer",
          description: "Maximum row cap injected or clamped via LIMIT (default 1000, max 5000)."
        }
      },
      required: ["sql", "subject"]
    },
    handler: async ({ sql, subject, maxRows = 1000 }) =>
      rewriteScopedQuery({ sql, subject, maxRows })
  });

  server.registerTool({
    name: "simulate_archive_access",
    description:
      "Simulates multi-role structured business archive lookup (customer, frontline_advisor, designer, after_sales_engineer) across desensitized enterprise project archives, proving role-bounded section and field isolation.",
    inputSchema: {
      type: "object",
      properties: {
        archiveId: {
          type: "string",
          description: "Sample archive identifier (ARCH-2026-CF-0089 or ARCH-2026-MD-0042)."
        },
        role: {
          type: "string",
          enum: ["customer", "frontline_advisor", "designer", "after_sales_engineer"],
          description: "Viewer business role."
        },
        actorId: {
          type: "string",
          description: "Caller user identifier."
        },
        regionId: {
          type: "string",
          description: "Caller region boundary (e.g., EAST, SOUTH)."
        },
        customerId: {
          type: "string",
          description: "Customer ownership ID verified when role='customer'."
        }
      },
      required: ["archiveId", "role", "actorId"]
    },
    handler: async (args) => simulateArchiveAccess(args)
  });

  server.registerResource({
    uri: "rbacguard://schema/sample-warehouse",
    name: "Sample Enterprise Warehouse Schema & 5-Layer RBAC Matrix",
    description:
      "Desensitized multi-region warehouse tables, column sensitivity tiers, and default-deny 5-layer role policy matrix.",
    mimeType: "application/json",
    reader: async () => JSON.stringify(WAREHOUSE_SCHEMA, null, 2)
  });

  server.registerPrompt({
    name: "safe_bi_analysis_guard",
    description:
      "Guides an analytical agent to generate policy-compliant, non-wildcard, partition-scoped SQL queries vetted through validate_sql_query and rewrite_scoped_query.",
    arguments: [
      {
        name: "role",
        description: "Calling role (e.g., east_regional_manager, south_sales_rep, hq_bi_analyst).",
        required: true
      },
      {
        name: "businessQuestion",
        description: "Natural language BI analysis question.",
        required: true
      },
      {
        name: "regionId",
        description: "Optional assigned region scope (e.g., EAST, SOUTH).",
        required: false
      }
    ],
    handler: async ({ role, businessQuestion, regionId = "assigned_region" }) => ({
      description: `Safe BI SQL generation guardrail for role '${role}'`,
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Answer the BI question "${businessQuestion}" strictly within role "${role}" (region scope: "${regionId}").`,
              "",
              "Mandatory SQL safety protocol:",
              "1. Read `rbacguard://schema/sample-warehouse` to inspect permitted tables and non-restricted columns.",
              "2. Never generate `SELECT *`, `UNION`, SQL comments, DDL/DML, or cross-region predicates.",
              "3. Always include explicit column names and required `region_id` / `owner_id` partition filters.",
              "4. Call `validate_sql_query` first; if valid, call `rewrite_scoped_query` to produce the sandboxed subquery view before execution."
            ].join("\n")
          }
        }
      ]
    })
  });

  return { server };
}
