/**
 * MCP Server wiring for @nexusclaw/mcp-digital-twin-replay.
 * Exposes 5 digital twin & anti-regression promotion tools, 1 active policy resource, and 1 triage prompt.
 */

import { McpServer } from "./protocol.mjs";
import { DECISIONS, DigitalTwinReplayEngine, SECURITY_INVARIANTS } from "./twin-engine.mjs";

export const SERVER_NAME = "@nexusclaw/mcp-digital-twin-replay";
export const SERVER_VERSION = "1.0.0";

export function createDigitalTwinReplayServer({ engine = new DigitalTwinReplayEngine() } = {}) {
  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
    instructions:
      "Productizes NexusClaw's 1:1 Digital Twin & anti-regression promotion flywheel. Capture baseline snapshots with create_twin_snapshot, codify expert annotations with register_golden_case, replay candidates via run_regression_replay, inspect release readiness with diff_policy_versions, and promote exclusively verified zero-regression versions via promote_verified_version."
  });

  server.registerTool({
    name: "create_twin_snapshot",
    description:
      "Create an isolated deterministic enterprise digital twin state snapshot (customers, regional quotas, and policy version vN) sealed with canonical SHA-256 hashes.",
    inputSchema: {
      type: "object",
      required: ["snapshotName", "policyVersion"],
      properties: {
        snapshotName: { type: "string", description: "Human-readable snapshot label." },
        orgId: { type: "string", description: "Tenant identifier." },
        policyVersion: { type: "string", description: "Baseline policy version tag (e.g. v1.0.0)." },
        policyRules: { type: "object", description: "Deterministic enterprise policy thresholds and guard flags." },
        customers: { type: "array", description: "Desensitized customer state objects." },
        regionalQuotas: { type: "object", description: "Regional quota configurations keyed by regionId." },
        setActive: { type: "boolean", description: "Whether to activate this snapshot immediately." }
      }
    },
    handler: async (args) => engine.createTwinSnapshot(args)
  });

  server.registerTool({
    name: "register_golden_case",
    description:
      "Register a golden regression test case distilled from an expert annotation, specifying scenario input, expected decision, security invariants, and legacy flag.",
    inputSchema: {
      type: "object",
      required: ["title", "input", "expectedDecision"],
      properties: {
        caseId: { type: "string", description: "Optional explicit case identifier (e.g. GC-006)." },
        title: { type: "string", description: "Concise case description." },
        domain: { type: "string", description: "Business domain (e.g. custom_furniture_enterprise, medical_device_enterprise)." },
        sourceAnnotation: { type: "string", description: "Expert review annotation or incident ticket reference." },
        input: { type: "object", description: "Deterministic scenario payload evaluated against the digital twin." },
        expectedDecision: { type: "string", enum: [...DECISIONS] },
        securityInvariants: {
          type: "array",
          description: `Security invariants that must hold (${SECURITY_INVARIANTS.join(", ")}).`
        },
        isLegacy: { type: "boolean", description: "Whether breaking this case constitutes a legacy regression." },
        snapshotId: { type: "string", description: "Optional target snapshot ID." }
      }
    },
    handler: async (args) => engine.registerGoldenCase(args)
  });

  server.registerTool({
    name: "run_regression_replay",
    description:
      "Deterministically reset the digital twin before each of N registered golden cases against candidate policy vN+1, returning pass rate, exact newly-broken legacy regressions[], and security invariant violations.",
    inputSchema: {
      type: "object",
      required: ["candidatePolicyVersion", "candidatePolicyRules"],
      properties: {
        snapshotId: { type: "string", description: "Snapshot ID to replay against (defaults to active snapshot)." },
        candidatePolicyVersion: { type: "string", description: "Candidate version tag (e.g. v1.1.0)." },
        candidatePolicyRules: { type: "object", description: "Candidate policy rules object." },
        baselinePolicyVersion: { type: "string", description: "Optional explicit baseline version." },
        baselinePolicyRules: { type: "object", description: "Optional explicit baseline rules." },
        caseIds: { type: "array", description: "Optional subset of golden case IDs." }
      }
    },
    handler: async (args) => engine.runRegressionReplay(args)
  });

  server.registerTool({
    name: "diff_policy_versions",
    description:
      "Compare baseline policy vN against candidate policy vN+1 rule-by-rule and case-by-case, returning an explicit release-readiness gate verdict (PROMOTE_ALLOWED vs PROMOTE_BLOCKED).",
    inputSchema: {
      type: "object",
      properties: {
        replayId: { type: "string", description: "Existing replay ID produced by run_regression_replay." },
        snapshotId: { type: "string" },
        baselinePolicyVersion: { type: "string" },
        baselinePolicyRules: { type: "object" },
        candidatePolicyVersion: { type: "string" },
        candidatePolicyRules: { type: "object" }
      }
    },
    handler: async (args) => engine.diffPolicyVersions(args)
  });

  server.registerTool({
    name: "promote_verified_version",
    description:
      "Atomically promote candidate policy vN+1 ONLY if regressions.length === 0 and all security invariants hold, recording a SHA-256 hash-chained promotion entry (or blocking/rolling back cleanly on failure).",
    inputSchema: {
      type: "object",
      required: ["replayId", "promotedBy"],
      properties: {
        replayId: { type: "string", description: "Replay ID whose candidate policy is being promoted." },
        promotedBy: { type: "string", description: "Release engineer or CI actor ID." },
        justification: { type: "string", description: "Release notes / change ticket reference." },
        simulateCommitFailure: {
          type: "boolean",
          description: "Optional test flag to verify clean atomic rollback when persistence fails."
        }
      }
    },
    handler: async (args) => engine.promoteVerifiedVersion(args)
  });

  server.registerResource({
    uri: "twin://policy/active-version",
    name: "Active Digital Twin Policy & Promotion Hash Chain",
    description:
      "Current active digital twin snapshot metadata, active policy version and rules, registered golden case count, and SHA-256 hash-chained promotion ledger.",
    mimeType: "application/json",
    reader: async () => engine.getActivePolicyResource()
  });

  server.registerPrompt({
    name: "triage_regression_diff",
    description:
      "Produce an engineering root-cause triage report for a digital twin policy diff, isolating regressed legacy cases, security invariant violations, and minimal corrective rule adjustments.",
    arguments: [
      {
        name: "replayId",
        description: "Replay run identifier (e.g. RPL-0001).",
        required: true
      },
      {
        name: "candidatePolicyVersion",
        description: "Candidate policy version label (e.g. v1.1.0-rc1).",
        required: false
      }
    ],
    handler: async ({ replayId, candidatePolicyVersion = "candidate" }) => ({
      description: `Regression triage template for replay ${replayId} (${candidatePolicyVersion})`,
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Triage the digital twin regression diff for replay '${replayId}' (candidate version '${candidatePolicyVersion}').`,
              "1. Call diff_policy_versions with this replayId and read twin://policy/active-version.",
              "2. List every rule change between baseline vN and candidate vN+1.",
              "3. Categorize every REGRESSED_LEGACY case and every security invariant violation with exact root-cause rule interaction.",
              "4. Propose the minimal rule adjustment required to reach 0 regressions and 0 invariant violations, then instruct a clean re-run of run_regression_replay before promote_verified_version."
            ].join("\n")
          }
        }
      ]
    })
  });

  return { server, engine };
}
