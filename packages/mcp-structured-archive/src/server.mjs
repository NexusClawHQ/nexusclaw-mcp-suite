/**
 * MCP Server wiring for @nexusclaw/mcp-structured-archive.
 * Exposes 5 enterprise archive tools, 1 3D entity model schema resource, and 1 handover summary prompt.
 */

import { McpServer } from "./protocol.mjs";
import {
  ACTOR_ROLES,
  ARTIFACT_TYPES,
  COMPLETENESS_GATES,
  LIFECYCLE_STAGES,
  StructuredArchiveEngine
} from "./archive-engine.mjs";

export const SERVER_NAME = "@nexusclaw/mcp-structured-archive";
export const SERVER_VERSION = "1.0.0";

export function createStructuredArchiveServer({ engine = new StructuredArchiveEngine() } = {}) {
  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
    instructions:
      "Use archive_interaction and link_design_or_ticket_artifact to maintain immutable 3D customer timelines across roles. Always query through query_role_archive or export_handover_dossier with the caller's exact role and store/region, and verify readiness with audit_archive_completeness prior to dispatch."
  });

  server.registerTool({
    name: "archive_interaction",
    description:
      "Store a structured multi-role interaction event indexed by orgId, storeOrRegionId, customerId, actorRole, and stage with automatic PII sanitization and immutable SHA-256 content hash chaining.",
    inputSchema: {
      type: "object",
      required: ["orgId", "storeOrRegionId", "customerId", "actorRole", "stage", "summary"],
      properties: {
        orgId: { type: "string", description: "Enterprise tenant identifier (e.g. ORG-FURN-01)." },
        storeOrRegionId: { type: "string", description: "Store or regional partition identifier (e.g. ST-SH-01, CN-SOUTH)." },
        customerId: { type: "string", description: "Desensitized customer or case entity identifier." },
        actorId: { type: "string", description: "Authenticated actor identifier." },
        actorRole: { type: "string", enum: [...ACTOR_ROLES], description: "Role of the recording actor." },
        stage: { type: "string", enum: [...LIFECYCLE_STAGES], description: "Workflow lifecycle stage." },
        summary: { type: "string", description: "Interaction summary (raw PII will be automatically redacted)." },
        attachments: { type: "array", description: "Optional attachment metadata list." },
        structuredFields: { type: "object", description: "Optional structured business attributes." },
        designOrderId: { type: "string", description: "Optional linked design order ID." },
        assignedDesignerId: { type: "string", description: "Optional assigned designer actor ID." },
        restrictedCommercialNotes: {
          type: "string",
          description: "Optional margin/commercial notes visible only to regional_manager."
        }
      }
    },
    handler: async (args) => engine.archiveInteraction(args)
  });

  server.registerTool({
    name: "link_design_or_ticket_artifact",
    description:
      "Bind a versioned artifact (floorplan recommendation, VR rendering revision, remote video triage snapshot, spare-part BOM, or measurement sheet) to a customer entity timeline with SHA-256 integrity hashing.",
    inputSchema: {
      type: "object",
      required: ["orgId", "storeOrRegionId", "customerId", "actorRole", "artifactType", "title", "uri"],
      properties: {
        orgId: { type: "string" },
        storeOrRegionId: { type: "string" },
        customerId: { type: "string" },
        actorId: { type: "string" },
        actorRole: { type: "string", enum: [...ACTOR_ROLES] },
        artifactType: { type: "string", enum: [...ARTIFACT_TYPES] },
        title: { type: "string" },
        revision: { type: "string", description: "Artifact revision tag (e.g. r1, r2)." },
        uri: { type: "string", description: "Artifact storage URI." },
        designOrderId: { type: "string" },
        assignedDesignerId: { type: "string" },
        linkedInteractionVersion: { type: "integer", description: "Optional interaction version number to bind to." },
        metadata: { type: "object", description: "Structured artifact metadata such as BOM SKU lines or fault codes." }
      }
    },
    handler: async (args) => engine.linkDesignOrTicketArtifact(args)
  });

  server.registerTool({
    name: "query_role_archive",
    description:
      "Query a customer archive with strict role and store/region isolation. Unauthorized cross-store, cross-org, or unassigned designer queries return structured ACCESS_DENIED.",
    inputSchema: {
      type: "object",
      required: ["orgId", "requesterStoreOrRegionId", "requesterId", "requesterRole", "customerId"],
      properties: {
        orgId: { type: "string" },
        requesterStoreOrRegionId: { type: "string" },
        requesterId: { type: "string" },
        requesterRole: { type: "string", enum: [...ACTOR_ROLES] },
        customerId: { type: "string" },
        assignedDesignOrderIds: { type: "array", description: "Design order IDs assigned to a designer requester." },
        authorizedCustomerIds: { type: "array", description: "Explicitly authorized customer IDs for cross-store engineering dispatch." },
        stageFilter: { type: "string", enum: [...LIFECYCLE_STAGES] }
      }
    },
    handler: async (args) => engine.queryRoleArchive(args)
  });

  server.registerTool({
    name: "audit_archive_completeness",
    description:
      "Verify whether a customer handover dossier satisfies required enterprise fields, linked artifacts, and SHA-256 chain integrity prior to onsite engineer dispatch, design handover, or management review.",
    inputSchema: {
      type: "object",
      required: ["orgId", "customerId"],
      properties: {
        orgId: { type: "string" },
        customerId: { type: "string" },
        targetGate: { type: "string", enum: [...COMPLETENESS_GATES] }
      }
    },
    handler: async (args) => engine.auditArchiveCompleteness(args)
  });

  server.registerTool({
    name: "export_handover_dossier",
    description:
      "Export a redacted, chronologically linked handover dossier in JSON or Markdown format for authorized personnel, enforcing the same role and store/region isolation rules as query_role_archive.",
    inputSchema: {
      type: "object",
      required: ["orgId", "requesterStoreOrRegionId", "requesterId", "requesterRole", "customerId"],
      properties: {
        orgId: { type: "string" },
        requesterStoreOrRegionId: { type: "string" },
        requesterId: { type: "string" },
        requesterRole: { type: "string", enum: [...ACTOR_ROLES] },
        customerId: { type: "string" },
        format: { type: "string", enum: ["json", "markdown"] },
        assignedDesignOrderIds: { type: "array" },
        authorizedCustomerIds: { type: "array" },
        targetGate: { type: "string", enum: [...COMPLETENESS_GATES] }
      }
    },
    handler: async (args) => engine.exportHandoverDossier(args)
  });

  server.registerResource({
    uri: "archive://schema/3d-entity-model",
    name: "3D Enterprise Structured Archive Entity Model",
    description:
      "Schema definition of NexusClaw's 3D archive model (orgId x storeOrRegionId x customerId), role visibility matrix, lifecycle stages, and live dossier counts.",
    mimeType: "application/json",
    reader: async () => engine.get3dEntityModelSchema()
  });

  server.registerPrompt({
    name: "summarize_customer_handover",
    description:
      "Generate a concise, PII-free role handover brief summarizing chronological interactions, linked design/triage artifacts, and completeness blockers.",
    arguments: [
      {
        name: "customerId",
        description: "Desensitized customer entity identifier (e.g. CUST-CF-2026-001).",
        required: true
      },
      {
        name: "requesterRole",
        description: "Receiving role (frontline_advisor, designer, after_sales_engineer, regional_manager).",
        required: false
      },
      {
        name: "targetGate",
        description: "Handover gate (onsite_dispatch, design_handover, management_review).",
        required: false
      }
    ],
    handler: async ({ customerId, requesterRole = "after_sales_engineer", targetGate = "onsite_dispatch" }) => ({
      description: `Handover brief template for ${customerId} (${requesterRole})`,
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Prepare a structured, PII-free enterprise handover brief for customer '${customerId}' addressed to role '${requesterRole}' ahead of gate '${targetGate}'.`,
              "1. Retrieve scoped context via query_role_archive and check readiness via audit_archive_completeness.",
              "2. Summarize chronological milestones across consultation, floorplan recommendation, VR design revisions, and remote video triage.",
              "3. List all linked artifacts (revisions, URIs, spare-part BOM SKUs) and verify SHA-256 chain status.",
              "4. Highlight any missing completeness requirements that block dispatch or signoff. Never ask for or output raw personal contact numbers or IDs."
            ].join("\n")
          }
        }
      ]
    })
  });

  return { server, engine };
}
