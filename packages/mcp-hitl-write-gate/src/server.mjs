import { McpServer, McpToolError } from "./protocol.mjs";
import { HitlGateError, HitlWriteGateEngine } from "./gate-engine.mjs";

export const SERVER_NAME = "@nexusclaw/mcp-hitl-write-gate";
export const SERVER_VERSION = "1.0.0";

function mapGateError(err) {
  if (err instanceof HitlGateError) {
    return new McpToolError(err.message, err.code, err.details);
  }
  return new McpToolError(err instanceof Error ? err.message : String(err), "HITL_GATE_ERROR");
}

export function createHitlWriteGateServer(engine = new HitlWriteGateEngine()) {
  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
    instructions:
      "NexusClaw HITL Write Gate. Never mutate ERP, CRM, quota, or financial records directly. Always propose_write_action, obtain explicit human approval via decide_approval, execute via execute_approved_action with exact original parameters, and use rollback_action if remediation is required."
  });

  server.registerTool({
    name: "propose_write_action",
    description:
      "Classifies write risk (low/medium/high/critical), captures an immutable before-state snapshot, computes canonical SHA-256 paramsHash, creates a pending approval ticket with TTL and retry budget, and records the proposal in the SHA-256 hash-chained audit ledger.",
    inputSchema: {
      type: "object",
      properties: {
        actionType: {
          type: "string",
          description: "Write operation type (e.g., apply_discount, erp_order_write, update_credit_limit, delete_record, update_note)."
        },
        targetEntity: {
          type: "string",
          description: "Target system entity collection (e.g., production_order, dealer_quota, crm_account, erp_invoice)."
        },
        targetId: {
          type: "string",
          description: "Unique identifier of the target record."
        },
        params: {
          type: "object",
          description: "Exact structured write parameters to lock under canonical SHA-256 paramsHash."
        },
        actorId: {
          type: "string",
          description: "Requesting agent or operator identifier."
        },
        justification: {
          type: "string",
          description: "Business rationale presented to human approvers."
        },
        beforeState: {
          type: "object",
          description: "Optional initial snapshot if registering a brand-new entity outside the pre-seeded store."
        },
        ttlSeconds: {
          type: "number",
          description: "Optional approval window override in seconds."
        },
        maxRetries: {
          type: "integer",
          description: "Optional retry circuit breaker threshold."
        }
      },
      required: ["actionType", "targetEntity", "targetId", "params", "actorId"]
    },
    handler: async (args) => {
      try {
        return engine.proposeWriteAction(args);
      } catch (err) {
        throw mapGateError(err);
      }
    }
  });

  server.registerTool({
    name: "decide_approval",
    description:
      "Records a human approver decision (approve or reject) with segregation-of-duties enforcement and appends the signed decision to the audit hash chain.",
    inputSchema: {
      type: "object",
      properties: {
        ticketId: {
          type: "string",
          description: "Approval ticket ID returned by propose_write_action."
        },
        approverId: {
          type: "string",
          description: "Unique human approver identifier (must differ from actorId for medium/high/critical writes)."
        },
        decision: {
          type: "string",
          enum: ["approve", "reject"],
          description: "Human approval decision."
        },
        comment: {
          type: "string",
          description: "Review notes recorded in the audit ledger."
        },
        approverRole: {
          type: "string",
          description: "Role of the human approver (e.g., regional_director, vp_finance)."
        }
      },
      required: ["ticketId", "approverId", "decision"]
    },
    handler: async (args) => {
      try {
        return engine.decideApproval(args);
      } catch (err) {
        throw mapGateError(err);
      }
    }
  });

  server.registerTool({
    name: "execute_approved_action",
    description:
      "Executes an approved write ticket while strictly enforcing approval status, TTL expiry, exact canonical SHA-256 paramsHash equality (blocking TOCTOU tampering), and the retry circuit breaker. Writes new state and appends an immutable entry to the SHA-256 audit chain.",
    inputSchema: {
      type: "object",
      properties: {
        ticketId: {
          type: "string",
          description: "Approved ticket identifier."
        },
        executorId: {
          type: "string",
          description: "Executing service or operator identifier."
        },
        params: {
          type: "object",
          description: "Execution parameters re-hashed and compared strictly against the approved paramsHash."
        },
        actionType: {
          type: "string",
          description: "Optional explicit actionType checked against the ticket commitment."
        },
        targetEntity: {
          type: "string",
          description: "Optional explicit targetEntity checked against the ticket commitment."
        },
        targetId: {
          type: "string",
          description: "Optional explicit targetId checked against the ticket commitment."
        },
        simulateFailure: {
          type: "boolean",
          description: "Optional test flag simulating downstream transient write failure to exercise the retry circuit breaker."
        }
      },
      required: ["ticketId", "executorId", "params"]
    },
    handler: async (args) => {
      try {
        return engine.executeApprovedAction(args);
      } catch (err) {
        throw mapGateError(err);
      }
    }
  });

  server.registerTool({
    name: "rollback_action",
    description:
      "One-click deterministic restoration of the pre-write snapshot captured at proposal time, appending a rollback record to the SHA-256 hash-chained audit ledger.",
    inputSchema: {
      type: "object",
      properties: {
        ticketId: {
          type: "string",
          description: "Executed ticket identifier to revert."
        },
        operatorId: {
          type: "string",
          description: "Operator triggering the deterministic rollback."
        },
        reason: {
          type: "string",
          description: "Incident or remediation reason logged to the audit chain."
        }
      },
      required: ["ticketId", "operatorId"]
    },
    handler: async (args) => {
      try {
        return engine.rollbackAction(args);
      } catch (err) {
        throw mapGateError(err);
      }
    }
  });

  server.registerTool({
    name: "verify_audit_chain",
    description:
      "Cryptographically verifies the full SHA-256 hash chain for sequence continuity, prevHash linkage, and payload integrity (verifies live ledger by default or an externally supplied audit entries array).",
    inputSchema: {
      type: "object",
      properties: {
        entries: {
          type: "array",
          description: "Optional external audit entry list to verify (omitting verifies the server's live hash chain)."
        }
      }
    },
    handler: async ({ entries } = {}) => engine.verifyAuditChain(entries)
  });

  server.registerResource({
    uri: "hitlgate://audit/latest",
    name: "Latest HITL Write Gate Audit Ledger",
    description: "Latest SHA-256 hash-chained audit entries, live integrity status, and active ticket count.",
    mimeType: "application/json",
    reader: async () => JSON.stringify(engine.getAuditSnapshot(50), null, 2)
  });

  server.registerPrompt({
    name: "prepare_approval_brief",
    description:
      "Generates a structured human-in-the-loop executive approval brief highlighting risk tier, before/after state diff, paramsHash commitment, TTL window, and rollback readiness.",
    arguments: [
      {
        name: "ticketId",
        description: "Pending HITL ticket identifier.",
        required: true
      },
      {
        name: "businessContext",
        description: "Short operational explanation of why the write action is requested.",
        required: true
      },
      {
        name: "riskSummary",
        description: "Optional pre-computed risk classification summary.",
        required: false
      }
    ],
    handler: async ({ ticketId, businessContext, riskSummary = "inspect ticket via propose_write_action output" }) => ({
      description: `Executive HITL approval brief for ticket ${ticketId}`,
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Prepare a concise, decision-ready Human-in-the-Loop approval brief for ticket "${ticketId}".`,
              "",
              "Include these mandatory sections:",
              "1. Risk Tier & Blast Radius (low/medium/high/critical + required approver role + segregation of duties check).",
              "2. Exact Before vs. Proposed After State Diff (highlighting financial amounts, discounts, quotas, or record deletions).",
              "3. Cryptographic Commitment: display canonical SHA-256 `paramsHash` and TTL expiration timestamp so approvers know parameters cannot be altered post-approval (TOCTOU protection).",
              "4. Rollback Plan: confirm deterministic snapshot restoration path via `rollback_action`.",
              "",
              `Business context: ${businessContext}`,
              `Risk summary: ${riskSummary}`
            ].join("\n")
          }
        }
      ]
    })
  });

  return { server, engine };
}
