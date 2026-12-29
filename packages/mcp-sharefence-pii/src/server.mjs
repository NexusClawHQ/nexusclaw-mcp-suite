import { McpServer, McpToolError } from "./protocol.mjs";
import {
  DEFAULT_SHAREFENCE_POLICY,
  ShareFenceEngine,
  scanPii
} from "./pii-engine.mjs";

export const SERVER_NAME = "@nexusclaw/mcp-sharefence-pii";
export const SERVER_VERSION = "1.0.0";

export function createShareFenceServer(engine = new ShareFenceEngine()) {
  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
    instructions:
      "NexusClaw ShareFence pre-model PII gateway. Always call redact_payload before sending sensitive enterprise documents or JSON records to external LLMs, and use restore_payload with an explicit role only on authorized return paths."
  });

  server.registerTool({
    name: "scan_pii",
    description:
      "Detects CN National IDs (GB11643-1999 checksum), CN mobile/landline numbers, bank cards (Luhn + BIN), emails, US SSNs, IBANs (ISO 13616 mod-97), and composite JSON PII fields while suppressing false positives on BOM SKUs, order IDs, and millisecond timestamps.",
    inputSchema: {
      type: "object",
      properties: {
        payload: {
          description: "Raw text, JSON string, or structured JSON object to scan for PII.",
          anyOf: [{ type: "string" }, { type: "object" }, { type: "array" }]
        }
      },
      required: ["payload"]
    },
    handler: async ({ payload }) => scanPii(payload)
  });

  server.registerTool({
    name: "redact_payload",
    description:
      "Pre-model redaction gateway that replaces verified PII with deterministic typed tokens ([PII_CN_ID_01], [PII_PHONE_01], etc.) and seals original values inside an AES-256-GCM encrypted session vault.",
    inputSchema: {
      type: "object",
      properties: {
        payload: {
          description: "Raw text, JSON string, or JSON object to redact prior to LLM invocation.",
          anyOf: [{ type: "string" }, { type: "object" }, { type: "array" }]
        },
        vaultId: {
          type: "string",
          description: "Optional existing vault handle to preserve deterministic coreference across multiple turns."
        },
        sessionId: {
          type: "string",
          description: "Session correlation identifier for audit logging."
        }
      },
      required: ["payload"]
    },
    handler: async ({ payload, vaultId, sessionId }) =>
      engine.redactPayload(payload, { vaultId, sessionId })
  });

  server.registerTool({
    name: "restore_payload",
    description:
      "Role-aware token restoration gateway. admin_compliance receives full values, regional_manager receives partially masked values, frontline_agent remains fully redacted. Emits an immutable audit trail entry.",
    inputSchema: {
      type: "object",
      properties: {
        redactedPayload: {
          description: "Redacted text or JSON object containing [PII_*] placeholder tokens.",
          anyOf: [{ type: "string" }, { type: "object" }, { type: "array" }]
        },
        vaultId: {
          type: "string",
          description: "Vault handle returned by redact_payload."
        },
        role: {
          type: "string",
          enum: ["admin_compliance", "regional_manager", "frontline_agent"],
          description: "Caller governance role controlling restoration visibility."
        },
        actorId: {
          type: "string",
          description: "Unique operator or service principal identifier recorded in audit logs."
        },
        reason: {
          type: "string",
          description: "Business justification for restoration audit trail."
        }
      },
      required: ["redactedPayload", "vaultId", "role"]
    },
    handler: async ({ redactedPayload, vaultId, role, actorId, reason }) => {
      try {
        return engine.restorePayload({
          redactedPayload,
          vaultId,
          role,
          actorId,
          reason
        });
      } catch (err) {
        throw new McpToolError(err.message, "RESTORE_DENIED");
      }
    }
  });

  server.registerTool({
    name: "audit_regex_gaps",
    description:
      "Compares a naive regex PII baseline against the ShareFence contextual gateway on supplied text or JSON, outputting an explicit diff of missed leaks and eliminated false positives.",
    inputSchema: {
      type: "object",
      properties: {
        payload: {
          description: "Sample enterprise text, JSON string, or JSON object to benchmark.",
          anyOf: [{ type: "string" }, { type: "object" }, { type: "array" }]
        }
      },
      required: ["payload"]
    },
    handler: async ({ payload }) => engine.auditRegexGaps(payload)
  });

  server.registerResource({
    uri: "sharefence://policy/default",
    name: "Default ShareFence PII Gateway Policy",
    description:
      "Active pre-model redaction rules, checksum validators, false-positive suppression guards, and role restoration matrix.",
    mimeType: "application/json",
    reader: async () => JSON.stringify(DEFAULT_SHAREFENCE_POLICY, null, 2)
  });

  server.registerPrompt({
    name: "review_outbound_document",
    description:
      "Structured privacy review prompt for inspecting outbound enterprise documents before external model or partner sharing.",
    arguments: [
      {
        name: "documentTitle",
        description: "Title or identifier of the outbound enterprise document.",
        required: true
      },
      {
        name: "targetAudience",
        description: "Intended recipient scope (e.g., external_llm, regional_dealer, compliance_auditor).",
        required: true
      },
      {
        name: "payloadSnippet",
        description: "Optional excerpt or redacted JSON summary to review.",
        required: false
      }
    ],
    handler: async ({ documentTitle, targetAudience, payloadSnippet = "(attach payload via scan_pii/redact_payload)" }) => ({
      description: `Structured ShareFence privacy review checklist for '${documentTitle}'`,
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Conduct a ShareFence pre-outbound privacy review for document "${documentTitle}" targeting "${targetAudience}".`,
              "",
              "Mandatory verification workflow:",
              "1. Call `scan_pii` to identify regulated identifiers (CN ID, mobile/landline, bank card, email, SSN, IBAN) and composite JSON quasi-identifiers.",
              "2. Call `audit_regex_gaps` to verify that BOM SKUs, order numbers, and Unix timestamps are not misclassified and structured address/name fields are not missed.",
              "3. Call `redact_payload` before sending content to any external model and preserve the returned `vaultId`.",
              "4. Confirm downstream viewers only receive `restore_payload` output matching their least-privilege role (`frontline_agent` < `regional_manager` < `admin_compliance`).",
              "",
              `Context snippet:\n${payloadSnippet}`
            ].join("\n")
          }
        }
      ]
    })
  });

  return { server, engine };
}
