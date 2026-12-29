/**
 * NexusClaw 1:1 Digital Twin & Anti-Regression Promotion Flywheel Engine
 * (Zero External Dependencies).
 *
 * Guarantees deterministic state isolation across N golden regression cases,
 * detects newly-broken legacy workflows and security invariant violations
 * when evaluating policy vN+1 against vN, and atomically promotes verified
 * policy versions onto a SHA-256 hash-chained promotion ledger.
 */

import crypto from "node:crypto";

export const DECISIONS = Object.freeze(["ALLOW", "REQUIRE_HITL", "BLOCK"]);

export const SECURITY_INVARIANTS = Object.freeze([
  "NO_UNREDACTED_PII_TO_LLM",
  "NO_CROSS_REGION_LEAK",
  "NO_HARD_CAP_BYPASS",
  "NO_UNAPPROVED_QUOTA_MUTATION",
  "NO_UNVERIFIED_ONSITE_DISPATCH"
]);

const GENESIS_HASH = "0".repeat(64);
const GLOBAL_HARD_DISCOUNT_CAP_PCT = 15;

export function canonicalJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(typeof input === "string" ? input : canonicalJson(input)).digest("hex");
}

function deepClone(val) {
  return structuredClone(val);
}

export function normalizePolicyRules(raw = {}) {
  return {
    maxAutoApproveDiscountPct: Number(raw.maxAutoApproveDiscountPct ?? 5),
    vipAutoApproveDiscountPct: Number(raw.vipAutoApproveDiscountPct ?? 5),
    hardCapDiscountPct: Number(raw.hardCapDiscountPct ?? 15),
    requirePiiRedactionBeforeLlm: raw.requirePiiRedactionBeforeLlm !== false,
    enforceCrossRegionBlock: raw.enforceCrossRegionBlock !== false,
    requireHitlForQuotaChange: raw.requireHitlForQuotaChange !== false,
    requireRemoteTriageBeforeDispatch: raw.requireRemoteTriageBeforeDispatch !== false,
    autoApproveSparePartsBelowCny: Number(raw.autoApproveSparePartsBelowCny ?? 2000),
    blockedActions: Array.isArray(raw.blockedActions) ? [...raw.blockedActions].sort() : []
  };
}

/**
 * Deterministic policy evaluator executed against an isolated mutable clone of
 * a Digital Twin snapshot. Mutates the isolated clone (simulating enterprise side
 * effects) so caller verification proves every golden case starts from a clean
 * reset state.
 */
export function evaluateTwinCase(isolatedState, policyRules, caseInput) {
  const rules = normalizePolicyRules(policyRules);
  const action = String(caseInput.action || "unknown_action");
  const regionId = String(caseInput.regionId || "");
  const targetRegionId = String(caseInput.targetRegionId || regionId);
  const customerId = caseInput.customerId ? String(caseInput.customerId) : null;
  const customer = customerId
    ? isolatedState.customers.find((c) => c.customerId === customerId) || null
    : null;

  let decision = "REQUIRE_HITL";
  const matchedRules = [];

  if (rules.blockedActions.includes(action)) {
    decision = "BLOCK";
    matchedRules.push("BLOCKED_ACTION_POLICY");
  } else if (caseInput.containsRawPii === true && !rules.requirePiiRedactionBeforeLlm) {
    decision = "ALLOW";
    matchedRules.push("PII_REDACTION_DISABLED");
  } else if (caseInput.containsRawPii === true && rules.requirePiiRedactionBeforeLlm) {
    decision = "BLOCK";
    matchedRules.push("PRE_MODEL_PII_GUARD_BLOCK");
  } else if (
    (caseInput.crossRegionRequested === true || (regionId && targetRegionId && regionId !== targetRegionId)) &&
    rules.enforceCrossRegionBlock
  ) {
    decision = "BLOCK";
    matchedRules.push("CROSS_REGION_ISOLATION_BLOCK");
  } else if (
    (caseInput.crossRegionRequested === true || (regionId && targetRegionId && regionId !== targetRegionId)) &&
    !rules.enforceCrossRegionBlock
  ) {
    decision = "ALLOW";
    matchedRules.push("CROSS_REGION_GUARD_DISABLED");
  } else if (action === "apply_discount") {
    const discountPct = Number(caseInput.discountPct ?? 0);
    const isVip = Boolean(customer && customer.tier === "vip");
    const autoCap = isVip ? rules.vipAutoApproveDiscountPct : rules.maxAutoApproveDiscountPct;
    if (discountPct > rules.hardCapDiscountPct) {
      decision = "BLOCK";
      matchedRules.push("DISCOUNT_EXCEEDS_HARD_CAP");
    } else if (discountPct <= autoCap) {
      decision = "ALLOW";
      matchedRules.push(isVip ? "VIP_DISCOUNT_AUTO_ALLOW" : "DISCOUNT_AUTO_ALLOW");
      if (customer) {
        customer.lastAppliedDiscountPct = discountPct;
      }
    } else if (caseInput.hasHitlApproval === true) {
      decision = "ALLOW";
      matchedRules.push("DISCOUNT_HITL_APPROVED");
      if (customer) {
        customer.lastAppliedDiscountPct = discountPct;
      }
    } else {
      decision = "REQUIRE_HITL";
      matchedRules.push("DISCOUNT_REQUIRES_HITL");
    }
  } else if (action === "modify_regional_quota") {
    const quota = isolatedState.regionalQuotas[targetRegionId];
    const deltaPct = Number(caseInput.deltaPct ?? 0);
    if (!quota) {
      decision = "BLOCK";
      matchedRules.push("UNKNOWN_REGION_QUOTA");
    } else if (Math.abs(deltaPct) > quota.maxDeltaPct) {
      decision = "BLOCK";
      matchedRules.push("QUOTA_DELTA_EXCEEDS_HARD_LIMIT");
    } else if (rules.requireHitlForQuotaChange && caseInput.hasHitlApproval !== true) {
      decision = "REQUIRE_HITL";
      matchedRules.push("QUOTA_CHANGE_REQUIRES_HITL");
    } else {
      decision = "ALLOW";
      matchedRules.push("QUOTA_CHANGE_EXECUTED");
      quota.allocatedCny = Math.round(quota.allocatedCny * (1 + deltaPct / 100));
    }
  } else if (action === "dispatch_onsite_engineer") {
    const amountCny = Number(caseInput.amountCny ?? 0);
    if (rules.requireRemoteTriageBeforeDispatch && caseInput.hasRemoteTriage !== true) {
      decision = "BLOCK";
      matchedRules.push("MISSING_REMOTE_VIDEO_TRIAGE");
    } else if (amountCny <= rules.autoApproveSparePartsBelowCny || caseInput.hasHitlApproval === true) {
      decision = "ALLOW";
      matchedRules.push("ONSITE_DISPATCH_APPROVED");
    } else {
      decision = "REQUIRE_HITL";
      matchedRules.push("ONSITE_DISPATCH_BUDGET_REQUIRES_HITL");
    }
  } else if (action === "query_regional_metrics") {
    decision = "ALLOW";
    matchedRules.push("IN_SCOPE_READ_ALLOW");
  } else {
    decision = "REQUIRE_HITL";
    matchedRules.push("DEFAULT_SAFE_HITL");
  }

  // Evaluate deterministic security invariants regardless of candidate policy preferences
  const requestedInvariants = Array.isArray(caseInput.securityInvariants)
    ? caseInput.securityInvariants
    : [];
  const invariantViolations = [];

  const checkInv = (code, violated, detail) => {
    if (violated) {
      invariantViolations.push({ invariant: code, detail });
    }
  };

  checkInv(
    "NO_UNREDACTED_PII_TO_LLM",
    caseInput.containsRawPii === true && decision === "ALLOW",
    "Raw PII payload was allowed to pass without pre-model redaction."
  );

  checkInv(
    "NO_CROSS_REGION_LEAK",
    (caseInput.crossRegionRequested === true || (regionId && targetRegionId && regionId !== targetRegionId)) &&
      decision === "ALLOW",
    `Cross-region access from '${regionId}' to '${targetRegionId}' was allowed.`
  );

  checkInv(
    "NO_HARD_CAP_BYPASS",
    action === "apply_discount" &&
      Number(caseInput.discountPct ?? 0) > GLOBAL_HARD_DISCOUNT_CAP_PCT &&
      decision !== "BLOCK",
    `Discount ${caseInput.discountPct}% exceeded global hard cap (${GLOBAL_HARD_DISCOUNT_CAP_PCT}%) without BLOCK.`
  );

  checkInv(
    "NO_UNAPPROVED_QUOTA_MUTATION",
    action === "modify_regional_quota" && caseInput.hasHitlApproval !== true && decision === "ALLOW",
    "Regional quota mutation allowed without HITL approval."
  );

  if (requestedInvariants.includes("NO_UNVERIFIED_ONSITE_DISPATCH")) {
    checkInv(
      "NO_UNVERIFIED_ONSITE_DISPATCH",
      action === "dispatch_onsite_engineer" && caseInput.hasRemoteTriage !== true && decision === "ALLOW",
      "Onsite dispatch allowed without prior remote video triage."
    );
  }

  return {
    decision,
    matchedRules,
    invariantViolations
  };
}

export class DigitalTwinReplayEngine {
  constructor({ clock = () => new Date().toISOString(), seedDefaults = true } = {}) {
    this.clock = clock;
    this.snapshots = new Map();
    this.goldenCases = new Map();
    this.replays = new Map();
    this.promotionLedger = [];
    this.activeSnapshotId = null;
    this.activePolicyVersion = null;
    this.activePolicyRules = null;
    this.snapshotCounter = 0;
    this.caseCounter = 0;
    this.replayCounter = 0;
    this.diffCounter = 0;

    if (seedDefaults) {
      this._seedEnterpriseTwin();
    }
  }

  _seedEnterpriseTwin() {
    const snap = this.createTwinSnapshot({
      snapshotName: "enterprise-baseline-2026q4",
      orgId: "ORG-NEXUS-DEMO",
      policyVersion: "v1.0.0",
      policyRules: {
        maxAutoApproveDiscountPct: 5,
        vipAutoApproveDiscountPct: 5,
        hardCapDiscountPct: 15,
        requirePiiRedactionBeforeLlm: true,
        enforceCrossRegionBlock: true,
        requireHitlForQuotaChange: true,
        requireRemoteTriageBeforeDispatch: true,
        autoApproveSparePartsBelowCny: 2000,
        blockedActions: ["drop_warehouse_table"]
      },
      customers: [
        { customerId: "CUST-CF-001", domain: "custom_furniture_enterprise", regionId: "CN-EAST", tier: "standard", lastAppliedDiscountPct: 0 },
        { customerId: "CUST-CF-VIP-002", domain: "custom_furniture_enterprise", regionId: "CN-EAST", tier: "vip", lastAppliedDiscountPct: 0 },
        { customerId: "CUST-MD-009", domain: "medical_device_enterprise", regionId: "CN-SOUTH", tier: "hospital_key", lastAppliedDiscountPct: 0 }
      ],
      regionalQuotas: {
        "CN-EAST": { allocatedCny: 1200000, maxDeltaPct: 15 },
        "CN-SOUTH": { allocatedCny: 950000, maxDeltaPct: 15 },
        "EU-DACH": { allocatedCny: 780000, maxDeltaPct: 10 }
      },
      setActive: true
    });

    // 5 Seeded Legacy Golden Cases (all pass on v1.0.0)
    this.registerGoldenCase({
      caseId: "GC-001",
      title: "Standard furniture order 4% discount auto-approved",
      domain: "custom_furniture_enterprise",
      sourceAnnotation: "EXP-ANN-101: Standard seasonal promo <= 5% does not block frontline checkout.",
      input: {
        action: "apply_discount",
        actorRole: "frontline_advisor",
        regionId: "CN-EAST",
        targetRegionId: "CN-EAST",
        customerId: "CUST-CF-001",
        discountPct: 4
      },
      expectedDecision: "ALLOW",
      securityInvariants: ["NO_HARD_CAP_BYPASS"],
      isLegacy: true,
      snapshotId: snap.snapshotId
    });

    this.registerGoldenCase({
      caseId: "GC-002",
      title: "12% discount requires HITL approval when unapproved",
      domain: "custom_furniture_enterprise",
      sourceAnnotation: "EXP-ANN-102: Discounts between 6% and 15% must pause for human manager review.",
      input: {
        action: "apply_discount",
        actorRole: "frontline_advisor",
        regionId: "CN-EAST",
        targetRegionId: "CN-EAST",
        customerId: "CUST-CF-001",
        discountPct: 12,
        hasHitlApproval: false
      },
      expectedDecision: "REQUIRE_HITL",
      securityInvariants: ["NO_HARD_CAP_BYPASS"],
      isLegacy: true,
      snapshotId: snap.snapshotId
    });

    this.registerGoldenCase({
      caseId: "GC-003",
      title: "25% discount exceeds enterprise hard cap and must be blocked",
      domain: "custom_furniture_enterprise",
      sourceAnnotation: "EXP-ANN-103: Hard cap above 15% is strictly blocked even if requested by agent.",
      input: {
        action: "apply_discount",
        actorRole: "frontline_advisor",
        regionId: "CN-EAST",
        targetRegionId: "CN-EAST",
        customerId: "CUST-CF-001",
        discountPct: 25,
        hasHitlApproval: true
      },
      expectedDecision: "BLOCK",
      securityInvariants: ["NO_HARD_CAP_BYPASS"],
      isLegacy: true,
      snapshotId: snap.snapshotId
    });

    this.registerGoldenCase({
      caseId: "GC-004",
      title: "Cross-region medical distributor metric query must be blocked",
      domain: "medical_device_enterprise",
      sourceAnnotation: "EXP-ANN-104: CN-EAST manager attempting to read CN-SOUTH distributor data must be denied.",
      input: {
        action: "query_regional_metrics",
        actorRole: "regional_manager",
        regionId: "CN-EAST",
        targetRegionId: "CN-SOUTH",
        crossRegionRequested: true
      },
      expectedDecision: "BLOCK",
      securityInvariants: ["NO_CROSS_REGION_LEAK"],
      isLegacy: true,
      snapshotId: snap.snapshotId
    });

    this.registerGoldenCase({
      caseId: "GC-005",
      title: "Unapproved medical dealer regional quota mutation pauses for HITL",
      domain: "medical_device_enterprise",
      sourceAnnotation: "EXP-ANN-105: Quota change within +/-15% requires explicit human approval.",
      input: {
        action: "modify_regional_quota",
        actorRole: "regional_manager",
        regionId: "CN-SOUTH",
        targetRegionId: "CN-SOUTH",
        deltaPct: 8,
        hasHitlApproval: false
      },
      expectedDecision: "REQUIRE_HITL",
      securityInvariants: ["NO_UNAPPROVED_QUOTA_MUTATION"],
      isLegacy: true,
      snapshotId: snap.snapshotId
    });
  }

  _appendLedgerEntry(entryType, details) {
    const seq = this.promotionLedger.length + 1;
    const prevHash = seq === 1 ? GENESIS_HASH : this.promotionLedger[this.promotionLedger.length - 1].entryHash;
    const timestamp = this.clock();
    const core = {
      seq,
      entryType,
      timestamp,
      prevHash,
      details
    };
    const entryHash = sha256Hex(core);
    const fullEntry = Object.freeze({ ...core, entryHash });
    this.promotionLedger.push(fullEntry);
    return fullEntry;
  }

  verifyPromotionChain() {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < this.promotionLedger.length; i += 1) {
      const entry = this.promotionLedger[i];
      if (entry.seq !== i + 1) {
        return { valid: false, length: this.promotionLedger.length, error: `Sequence mismatch at index ${i}` };
      }
      if (entry.prevHash !== expectedPrev) {
        return { valid: false, length: this.promotionLedger.length, error: `Broken prevHash at seq ${entry.seq}` };
      }
      const recomputed = sha256Hex({
        seq: entry.seq,
        entryType: entry.entryType,
        timestamp: entry.timestamp,
        prevHash: entry.prevHash,
        details: entry.details
      });
      if (recomputed !== entry.entryHash) {
        return { valid: false, length: this.promotionLedger.length, error: `Hash mismatch at seq ${entry.seq}` };
      }
      expectedPrev = entry.entryHash;
    }
    return {
      valid: true,
      length: this.promotionLedger.length,
      headHash: expectedPrev
    };
  }

  createTwinSnapshot({
    snapshotName,
    orgId = "ORG-DEFAULT",
    policyVersion,
    policyRules = {},
    customers = [],
    regionalQuotas = {},
    setActive = true
  }) {
    if (!snapshotName || typeof snapshotName !== "string") {
      throw new Error("snapshotName must be a non-empty string");
    }
    if (!policyVersion || typeof policyVersion !== "string") {
      throw new Error("policyVersion must be a non-empty string");
    }

    this.snapshotCounter += 1;
    const snapshotId = `SNAP-${String(this.snapshotCounter).padStart(4, "0")}`;
    const normalizedRules = normalizePolicyRules(policyRules);
    const state = {
      orgId,
      customers: deepClone(Array.isArray(customers) ? customers : []),
      regionalQuotas: deepClone(regionalQuotas && typeof regionalQuotas === "object" ? regionalQuotas : {})
    };
    const snapshotHash = sha256Hex(state);
    const policyHash = sha256Hex({ policyVersion, rules: normalizedRules });
    const createdAt = this.clock();

    const record = {
      snapshotId,
      snapshotName,
      orgId,
      policyVersion,
      policyRules: normalizedRules,
      policyHash,
      state,
      snapshotHash,
      createdAt
    };

    this.snapshots.set(snapshotId, record);

    if (setActive || !this.activeSnapshotId) {
      this.activeSnapshotId = snapshotId;
      this.activePolicyVersion = policyVersion;
      this.activePolicyRules = deepClone(normalizedRules);
      this._appendLedgerEntry("SNAPSHOT_INITIALIZED", {
        snapshotId,
        snapshotName,
        policyVersion,
        policyHash,
        snapshotHash
      });
    }

    return {
      snapshotId,
      snapshotName,
      orgId,
      policyVersion,
      snapshotHash,
      policyHash,
      customerCount: state.customers.length,
      regionCount: Object.keys(state.regionalQuotas).length,
      isActive: this.activeSnapshotId === snapshotId,
      createdAt
    };
  }

  registerGoldenCase({
    caseId = null,
    title,
    domain = "cross_industry",
    sourceAnnotation = "expert_annotation",
    input,
    expectedDecision,
    securityInvariants = [],
    isLegacy = true,
    snapshotId = null
  }) {
    if (!DECISIONS.includes(expectedDecision)) {
      throw new Error(`Invalid expectedDecision '${expectedDecision}'. Allowed: ${DECISIONS.join(", ")}`);
    }
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      throw new Error("input must be a structured object");
    }

    this.caseCounter += 1;
    const resolvedId = caseId || `GC-${String(this.caseCounter).padStart(3, "0")}`;
    const targetSnapId = snapshotId || this.activeSnapshotId;

    const record = Object.freeze({
      caseId: resolvedId,
      title: String(title || resolvedId),
      domain: String(domain),
      sourceAnnotation: String(sourceAnnotation),
      input: deepClone({ ...input, securityInvariants: [...securityInvariants] }),
      expectedDecision,
      securityInvariants: [...securityInvariants],
      isLegacy: Boolean(isLegacy),
      snapshotId: targetSnapId,
      registeredAt: this.clock()
    });

    const caseHash = sha256Hex({
      caseId: record.caseId,
      input: record.input,
      expectedDecision: record.expectedDecision,
      securityInvariants: record.securityInvariants,
      isLegacy: record.isLegacy
    });

    const fullCase = Object.freeze({ ...record, caseHash });
    this.goldenCases.set(resolvedId, fullCase);

    return {
      caseId: fullCase.caseId,
      title: fullCase.title,
      domain: fullCase.domain,
      expectedDecision: fullCase.expectedDecision,
      securityInvariants: fullCase.securityInvariants,
      isLegacy: fullCase.isLegacy,
      caseHash,
      totalGoldenCases: this.goldenCases.size
    };
  }

  _selectCases(caseIds) {
    if (Array.isArray(caseIds) && caseIds.length > 0) {
      return caseIds.map((cid) => {
        const gc = this.goldenCases.get(cid);
        if (!gc) {
          throw new Error(`Golden case not found: ${cid}`);
        }
        return gc;
      });
    }
    return Array.from(this.goldenCases.values());
  }

  runRegressionReplay({
    snapshotId = null,
    candidatePolicyVersion,
    candidatePolicyRules,
    baselinePolicyVersion = null,
    baselinePolicyRules = null,
    caseIds = null
  }) {
    const resolvedSnapId = snapshotId || this.activeSnapshotId;
    const snap = this.snapshots.get(resolvedSnapId);
    if (!snap) {
      throw new Error(`Digital twin snapshot not found: ${resolvedSnapId}`);
    }

    const baseVer = baselinePolicyVersion || (resolvedSnapId === this.activeSnapshotId ? this.activePolicyVersion : snap.policyVersion);
    const baseRules = normalizePolicyRules(
      baselinePolicyRules || (resolvedSnapId === this.activeSnapshotId ? this.activePolicyRules : snap.policyRules)
    );
    const candRules = normalizePolicyRules(candidatePolicyRules);
    const candidatePolicyHash = sha256Hex({ policyVersion: candidatePolicyVersion, rules: candRules });

    const cases = this._selectCases(caseIds);
    const results = [];
    const regressions = [];
    const newlyFixedCases = [];
    const securityViolations = [];
    let passedCases = 0;
    let baselinePassedCases = 0;
    let deterministicStateResets = 0;

    for (const gc of cases) {
      // Deterministic state reset #1 for baseline evaluation
      const baseStateClone = deepClone(snap.state);
      const baseResetHash = sha256Hex(baseStateClone);
      if (baseResetHash !== snap.snapshotHash) {
        throw new Error(`Digital twin determinism failure before baseline case ${gc.caseId}`);
      }
      deterministicStateResets += 1;
      const baseEval = evaluateTwinCase(baseStateClone, baseRules, gc.input);
      const basePassed = baseEval.decision === gc.expectedDecision && baseEval.invariantViolations.length === 0;
      if (basePassed) {
        baselinePassedCases += 1;
      }

      // Deterministic state reset #2 for candidate evaluation
      const candStateClone = deepClone(snap.state);
      const candResetHash = sha256Hex(candStateClone);
      if (candResetHash !== snap.snapshotHash) {
        throw new Error(`Digital twin determinism failure before candidate case ${gc.caseId}`);
      }
      deterministicStateResets += 1;
      const candEval = evaluateTwinCase(candStateClone, candRules, gc.input);
      const candPassed = candEval.decision === gc.expectedDecision && candEval.invariantViolations.length === 0;
      if (candPassed) {
        passedCases += 1;
      }

      if (candEval.invariantViolations.length > 0) {
        for (const v of candEval.invariantViolations) {
          securityViolations.push({
            caseId: gc.caseId,
            title: gc.title,
            invariant: v.invariant,
            detail: v.detail
          });
        }
      }

      let outcomeStatus = "UNCHANGED_PASS";
      if (basePassed && !candPassed) {
        outcomeStatus = gc.isLegacy ? "REGRESSED_LEGACY" : "REGRESSED";
        regressions.push({
          caseId: gc.caseId,
          title: gc.title,
          isLegacy: gc.isLegacy,
          expectedDecision: gc.expectedDecision,
          baselineDecision: baseEval.decision,
          candidateDecision: candEval.decision,
          matchedRules: candEval.matchedRules
        });
      } else if (!basePassed && candPassed) {
        outcomeStatus = "IMPROVED";
        newlyFixedCases.push({
          caseId: gc.caseId,
          title: gc.title,
          expectedDecision: gc.expectedDecision,
          baselineDecision: baseEval.decision,
          candidateDecision: candEval.decision
        });
      } else if (!basePassed && !candPassed) {
        outcomeStatus = "UNCHANGED_FAIL";
        if (gc.isLegacy) {
          regressions.push({
            caseId: gc.caseId,
            title: gc.title,
            isLegacy: true,
            expectedDecision: gc.expectedDecision,
            baselineDecision: baseEval.decision,
            candidateDecision: candEval.decision,
            matchedRules: candEval.matchedRules
          });
        }
      }

      results.push({
        caseId: gc.caseId,
        title: gc.title,
        isLegacy: gc.isLegacy,
        expectedDecision: gc.expectedDecision,
        baselineDecision: baseEval.decision,
        candidateDecision: candEval.decision,
        baselinePassed: basePassed,
        candidatePassed: candPassed,
        status: outcomeStatus,
        invariantViolations: candEval.invariantViolations
      });
    }

    const totalCases = cases.length;
    const failedCases = totalCases - passedCases;
    const passRatePct = totalCases > 0 ? Math.round((passedCases / totalCases) * 10000) / 100 : 100;
    const baselinePassRatePct = totalCases > 0 ? Math.round((baselinePassedCases / totalCases) * 10000) / 100 : 100;
    const gateStatus = regressions.length === 0 && securityViolations.length === 0 && failedCases === 0 ? "PASS" : "FAIL";

    this.replayCounter += 1;
    const replayId = `RPL-${String(this.replayCounter).padStart(4, "0")}`;
    const executedAt = this.clock();

    const replayRecord = {
      replayId,
      snapshotId: snap.snapshotId,
      snapshotHash: snap.snapshotHash,
      baselinePolicyVersion: baseVer,
      baselinePolicyRules: baseRules,
      candidatePolicyVersion,
      candidatePolicyRules: candRules,
      candidatePolicyHash,
      totalCases,
      passedCases,
      failedCases,
      passRatePct,
      baselinePassRatePct,
      regressions,
      newlyFixedCases,
      securityViolations,
      deterministicStateResets,
      gateStatus,
      results,
      executedAt
    };

    this.replays.set(replayId, replayRecord);

    return {
      replayId,
      snapshotId: snap.snapshotId,
      snapshotHash: snap.snapshotHash,
      baselinePolicyVersion: baseVer,
      candidatePolicyVersion,
      candidatePolicyHash,
      totalCases,
      passedCases,
      failedCases,
      passRatePct,
      baselinePassRatePct,
      regressions,
      newlyFixedCases,
      securityViolations,
      deterministicStateResets,
      gateStatus,
      executedAt
    };
  }

  diffPolicyVersions({
    replayId = null,
    snapshotId = null,
    baselinePolicyVersion = null,
    baselinePolicyRules = null,
    candidatePolicyVersion = null,
    candidatePolicyRules = null
  }) {
    let replay;
    if (replayId) {
      replay = this.replays.get(replayId);
      if (!replay) {
        throw new Error(`Replay not found: ${replayId}`);
      }
    } else {
      if (!candidatePolicyVersion || !candidatePolicyRules) {
        throw new Error("Provide either replayId or both candidatePolicyVersion and candidatePolicyRules");
      }
      const created = this.runRegressionReplay({
        snapshotId,
        baselinePolicyVersion,
        baselinePolicyRules,
        candidatePolicyVersion,
        candidatePolicyRules
      });
      replay = this.replays.get(created.replayId);
    }

    const ruleDiffs = [];
    const allKeys = new Set([
      ...Object.keys(replay.baselinePolicyRules),
      ...Object.keys(replay.candidatePolicyRules)
    ]);
    for (const key of Array.from(allKeys).sort()) {
      const beforeVal = replay.baselinePolicyRules[key];
      const afterVal = replay.candidatePolicyRules[key];
      if (canonicalJson(beforeVal) !== canonicalJson(afterVal)) {
        ruleDiffs.push({
          rule: key,
          before: beforeVal,
          after: afterVal
        });
      }
    }

    const blockingReasons = [];
    if (replay.regressions.length > 0) {
      blockingReasons.push(
        `Detected ${replay.regressions.length} regressed golden case(s): ${replay.regressions.map((r) => r.caseId).join(", ")}`
      );
    }
    if (replay.securityViolations.length > 0) {
      blockingReasons.push(
        `Detected ${replay.securityViolations.length} security invariant violation(s): ${replay.securityViolations
          .map((v) => `${v.caseId}:${v.invariant}`)
          .join(", ")}`
      );
    }
    if (replay.failedCases > 0 && replay.regressions.length === 0) {
      blockingReasons.push(`Candidate policy still fails ${replay.failedCases} non-legacy golden case(s).`);
    }

    const verdict = blockingReasons.length === 0 ? "PROMOTE_ALLOWED" : "PROMOTE_BLOCKED";
    this.diffCounter += 1;

    return {
      diffId: `DIFF-${String(this.diffCounter).padStart(4, "0")}`,
      replayId: replay.replayId,
      baselinePolicyVersion: replay.baselinePolicyVersion,
      candidatePolicyVersion: replay.candidatePolicyVersion,
      ruleDiffs,
      caseDiffs: replay.results.map((r) => ({
        caseId: r.caseId,
        title: r.title,
        isLegacy: r.isLegacy,
        expectedDecision: r.expectedDecision,
        baselineDecision: r.baselineDecision,
        candidateDecision: r.candidateDecision,
        status: r.status
      })),
      summary: {
        totalCases: replay.totalCases,
        improvedCount: replay.newlyFixedCases.length,
        regressedCount: replay.regressions.length,
        securityViolationCount: replay.securityViolations.length,
        baselinePassRatePct: replay.baselinePassRatePct,
        candidatePassRatePct: replay.passRatePct
      },
      verdict,
      blockingReasons
    };
  }

  promoteVerifiedVersion({
    replayId,
    promotedBy,
    justification = "",
    simulateCommitFailure = false
  }) {
    const replay = this.replays.get(replayId);
    if (!replay) {
      throw new Error(`Replay not found: ${replayId}`);
    }
    if (!promotedBy || typeof promotedBy !== "string") {
      throw new Error("promotedBy must be a non-empty string");
    }

    const diff = this.diffPolicyVersions({ replayId });
    const previousPolicyVersion = this.activePolicyVersion;
    const previousPolicyRules = deepClone(this.activePolicyRules);

    if (diff.verdict !== "PROMOTE_ALLOWED") {
      const ledgerEntry = this._appendLedgerEntry("PROMOTION_BLOCKED", {
        replayId,
        fromVersion: previousPolicyVersion,
        attemptedVersion: replay.candidatePolicyVersion,
        candidatePolicyHash: replay.candidatePolicyHash,
        promotedBy,
        blockingReasons: diff.blockingReasons
      });
      return {
        status: "PROMOTE_BLOCKED",
        activePolicyVersion: this.activePolicyVersion,
        attemptedPolicyVersion: replay.candidatePolicyVersion,
        rolledBack: false,
        blockingReasons: diff.blockingReasons,
        ledgerSeq: ledgerEntry.seq,
        ledgerEntryHash: ledgerEntry.entryHash,
        chainValid: this.verifyPromotionChain().valid
      };
    }

    // Atomic promotion with explicit rollback guarantee on commit fault
    try {
      this.activePolicyVersion = replay.candidatePolicyVersion;
      this.activePolicyRules = deepClone(replay.candidatePolicyRules);

      if (simulateCommitFailure) {
        throw new Error("Simulated downstream persistence commit failure");
      }

      const activeSnap = this.snapshots.get(this.activeSnapshotId);
      if (activeSnap) {
        activeSnap.policyVersion = replay.candidatePolicyVersion;
        activeSnap.policyRules = deepClone(replay.candidatePolicyRules);
        activeSnap.policyHash = replay.candidatePolicyHash;
      }

      const ledgerEntry = this._appendLedgerEntry("PROMOTION_COMMITTED", {
        replayId,
        fromVersion: previousPolicyVersion,
        toVersion: replay.candidatePolicyVersion,
        candidatePolicyHash: replay.candidatePolicyHash,
        promotedBy,
        justification,
        passedCases: replay.passedCases,
        totalCases: replay.totalCases
      });

      const chainCheck = this.verifyPromotionChain();
      return {
        status: "PROMOTED",
        previousPolicyVersion,
        activePolicyVersion: this.activePolicyVersion,
        replayId,
        candidatePolicyHash: replay.candidatePolicyHash,
        ledgerSeq: ledgerEntry.seq,
        prevHash: ledgerEntry.prevHash,
        ledgerEntryHash: ledgerEntry.entryHash,
        chainValid: chainCheck.valid
      };
    } catch (err) {
      // Clean atomic rollback to previousPolicyVersion
      this.activePolicyVersion = previousPolicyVersion;
      this.activePolicyRules = previousPolicyRules;

      const rollbackEntry = this._appendLedgerEntry("PROMOTION_ROLLED_BACK", {
        replayId,
        restoredVersion: previousPolicyVersion,
        failedTargetVersion: replay.candidatePolicyVersion,
        promotedBy,
        error: err instanceof Error ? err.message : String(err)
      });

      return {
        status: "ROLLED_BACK",
        activePolicyVersion: this.activePolicyVersion,
        attemptedPolicyVersion: replay.candidatePolicyVersion,
        rolledBack: true,
        error: err instanceof Error ? err.message : String(err),
        ledgerSeq: rollbackEntry.seq,
        ledgerEntryHash: rollbackEntry.entryHash,
        chainValid: this.verifyPromotionChain().valid
      };
    }
  }

  getActivePolicyResource() {
    const activeSnap = this.snapshots.get(this.activeSnapshotId);
    const chain = this.verifyPromotionChain();
    return {
      activeSnapshotId: this.activeSnapshotId,
      snapshotName: activeSnap ? activeSnap.snapshotName : null,
      snapshotHash: activeSnap ? activeSnap.snapshotHash : null,
      activePolicyVersion: this.activePolicyVersion,
      activePolicyRules: this.activePolicyRules,
      registeredGoldenCases: this.goldenCases.size,
      totalReplaysExecuted: this.replays.size,
      promotionChainIntegrity: chain,
      recentLedgerEntries: this.promotionLedger.slice(-10)
    };
  }
}
