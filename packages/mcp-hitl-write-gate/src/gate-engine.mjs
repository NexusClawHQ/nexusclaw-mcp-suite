import crypto from "node:crypto";

const GENESIS_HASH = "0".repeat(64);

export function canonicalStringify(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`);
  return `{${pairs.join(",")}}`;
}

export function sha256Hex(input) {
  return crypto.createHash("sha256").update(input, "utf8").digest("hex");
}

export function computeParamsHash({ actionType, targetEntity, targetId, params }) {
  return sha256Hex(
    canonicalStringify({
      actionType,
      targetEntity,
      targetId,
      params
    })
  );
}

function deepClone(value) {
  if (value === undefined) return undefined;
  return JSON.parse(JSON.stringify(value));
}

export function classifyWriteRisk({ actionType, targetEntity = "", params = {} }) {
  const action = String(actionType || "").toLowerCase();
  const reasons = [];
  let level = "high";

  const criticalActions = new Set([
    "delete_record",
    "bulk_update",
    "wire_payout",
    "revoke_access",
    "modify_tax_policy",
    "purge_archive"
  ]);
  const highActions = new Set([
    "apply_discount",
    "modify_price",
    "update_credit_limit",
    "erp_order_write",
    "change_dealer_quota",
    "approve_refund",
    "update_contract_terms"
  ]);
  const mediumActions = new Set([
    "update_inventory",
    "update_schedule",
    "reassign_ticket",
    "update_status",
    "create_record"
  ]);
  const lowActions = new Set(["update_note", "append_tag", "add_comment"]);

  if (criticalActions.has(action)) {
    level = "critical";
    reasons.push(`Action '${action}' is classified as destructive or high-blast-radius`);
  } else if (highActions.has(action)) {
    level = "high";
    reasons.push(`Action '${action}' mutates financial, pricing, or ERP state`);
  } else if (mediumActions.has(action)) {
    level = "medium";
    reasons.push(`Action '${action}' mutates operational workflow state`);
  } else if (lowActions.has(action)) {
    level = "low";
    reasons.push(`Action '${action}' is an annotation-only non-financial write`);
  } else {
    level = "high";
    reasons.push(`Unknown action '${action}' defaults to high risk (fail-closed)`);
  }

  const amount = Number(params.amount ?? params.deltaAmount ?? params.creditLimit ?? 0);
  const discountPct = Number(params.discountPct ?? params.rebatePct ?? 0);
  const affectedCount = Number(params.affectedCount ?? (Array.isArray(params.recordIds) ? params.recordIds.length : 1));

  if (affectedCount > 10) {
    level = "critical";
    reasons.push(`Batch impact (${affectedCount} records) exceeds bulk threshold (10)`);
  }
  if (Number.isFinite(amount) && amount >= 200000) {
    level = "critical";
    reasons.push(`Monetary impact (${amount}) exceeds critical threshold (200000)`);
  } else if (Number.isFinite(amount) && amount >= 50000 && (level === "low" || level === "medium")) {
    level = "high";
    reasons.push(`Monetary impact (${amount}) exceeds high-risk threshold (50000)`);
  }
  if (Number.isFinite(discountPct) && discountPct >= 25) {
    level = "critical";
    reasons.push(`Discount/rebate (${discountPct}%) exceeds critical approval threshold (25%)`);
  } else if (Number.isFinite(discountPct) && discountPct >= 10 && (level === "low" || level === "medium")) {
    level = "high";
    reasons.push(`Discount/rebate (${discountPct}%) exceeds high-risk threshold (10%)`);
  }
  if (String(targetEntity).toLowerCase().includes("ledger") && level !== "critical") {
    level = "high";
    reasons.push("Financial ledger target elevates risk level");
  }

  const policyByLevel = {
    low: { defaultTtlSeconds: 1800, maxRetries: 3, requiredApproverRole: "team_lead", requireSegregationOfDuties: false },
    medium: { defaultTtlSeconds: 900, maxRetries: 3, requiredApproverRole: "operations_manager", requireSegregationOfDuties: true },
    high: { defaultTtlSeconds: 600, maxRetries: 3, requiredApproverRole: "regional_director", requireSegregationOfDuties: true },
    critical: { defaultTtlSeconds: 300, maxRetries: 2, requiredApproverRole: "vp_finance_and_compliance", requireSegregationOfDuties: true }
  };

  return {
    riskLevel: level,
    riskReasons: reasons,
    ...policyByLevel[level]
  };
}

export function verifyAuditChain(entries) {
  if (!Array.isArray(entries)) {
    return {
      valid: false,
      totalEntries: 0,
      brokenAtIndex: 0,
      errors: ["Audit chain must be an array"],
      headHash: null
    };
  }

  const errors = [];
  let brokenAtIndex = null;
  let expectedPrevHash = GENESIS_HASH;

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!entry || typeof entry !== "object") {
      errors.push(`Entry at index ${i} is not an object`);
      if (brokenAtIndex === null) brokenAtIndex = i;
      continue;
    }

    if (entry.sequence !== i) {
      errors.push(`Index ${i}: expected sequence ${i}, got ${entry.sequence}`);
      if (brokenAtIndex === null) brokenAtIndex = i;
    }

    if (entry.prevHash !== expectedPrevHash) {
      errors.push(`Index ${i}: prevHash mismatch (expected ${expectedPrevHash}, got ${entry.prevHash})`);
      if (brokenAtIndex === null) brokenAtIndex = i;
    }

    const recomputedHash = sha256Hex(
      canonicalStringify({
        sequence: entry.sequence,
        timestamp: entry.timestamp,
        eventType: entry.eventType,
        ticketId: entry.ticketId,
        actorId: entry.actorId,
        details: entry.details,
        prevHash: entry.prevHash
      })
    );

    if (entry.entryHash !== recomputedHash) {
      errors.push(`Index ${i}: entryHash tampered (expected ${recomputedHash}, got ${entry.entryHash})`);
      if (brokenAtIndex === null) brokenAtIndex = i;
    }

    expectedPrevHash = entry.entryHash;
  }

  return {
    valid: errors.length === 0,
    totalEntries: entries.length,
    brokenAtIndex,
    errors,
    headHash: entries.length > 0 ? entries[entries.length - 1].entryHash : GENESIS_HASH
  };
}

function createDefaultEnterpriseStore() {
  return new Map([
    [
      "production_order:ORD-CF-2026-1001",
      {
        orderId: "ORD-CF-2026-1001",
        segment: "custom_furniture",
        region: "EAST",
        status: "scheduled",
        discountPct: 5,
        amount: 68000,
        currency: "CNY",
        notes: "Standard whole-home cabinet batch"
      }
    ],
    [
      "dealer_quota:QUOTA-MD-EAST-01",
      {
        quotaId: "QUOTA-MD-EAST-01",
        segment: "medical_device",
        region: "EAST",
        quarterlyTarget: 500000,
        rebatePct: 4,
        creditLimit: 180000,
        status: "active"
      }
    ],
    [
      "crm_account:ACCT-CF-8820",
      {
        accountId: "ACCT-CF-8820",
        region: "SOUTH",
        tier: "gold",
        creditLimit: 120000,
        status: "active"
      }
    ],
    [
      "erp_invoice:INV-2026-8801",
      {
        invoiceId: "INV-2026-8801",
        region: "NORTH",
        amount: 42000,
        currency: "CNY",
        status: "draft"
      }
    ]
  ]);
}

export class HitlGateError extends Error {
  constructor(message, code, details = undefined) {
    super(message);
    this.name = "HitlGateError";
    this.code = code;
    this.details = details;
  }
}

export class HitlWriteGateEngine {
  constructor({ clock = () => Date.now(), initialStore = createDefaultEnterpriseStore() } = {}) {
    this.clock = clock;
    this.store = new Map();
    for (const [key, val] of initialStore.entries()) {
      this.store.set(key, deepClone(val));
    }
    this.tickets = new Map();
    this.auditChain = [];
  }

  _entityKey(targetEntity, targetId) {
    return `${targetEntity}:${targetId}`;
  }

  _appendAudit(eventType, ticketId, actorId, details) {
    const sequence = this.auditChain.length;
    const prevHash = sequence === 0 ? GENESIS_HASH : this.auditChain[sequence - 1].entryHash;
    const timestamp = new Date(this.clock()).toISOString();
    const entryBody = {
      sequence,
      timestamp,
      eventType,
      ticketId,
      actorId,
      details: deepClone(details),
      prevHash
    };
    const entryHash = sha256Hex(canonicalStringify(entryBody));
    const fullEntry = { ...entryBody, entryHash };
    this.auditChain.push(fullEntry);
    return fullEntry;
  }

  getEntityState(targetEntity, targetId) {
    const key = this._entityKey(targetEntity, targetId);
    return this.store.has(key) ? deepClone(this.store.get(key)) : null;
  }

  proposeWriteAction({
    actionType,
    targetEntity,
    targetId,
    params,
    actorId,
    justification = "",
    beforeState = undefined,
    ttlSeconds = undefined,
    maxRetries = undefined
  }) {
    if (!params || typeof params !== "object" || Array.isArray(params)) {
      throw new HitlGateError("params must be a non-null JSON object", "INVALID_PARAMS");
    }

    const risk = classifyWriteRisk({ actionType, targetEntity, params });
    const key = this._entityKey(targetEntity, targetId);
    if (beforeState !== undefined && !this.store.has(key)) {
      this.store.set(key, deepClone(beforeState));
    }
    const capturedBeforeState = this.store.has(key) ? deepClone(this.store.get(key)) : null;

    const nowMs = this.clock();
    const effectiveTtl = typeof ttlSeconds === "number" ? ttlSeconds : risk.defaultTtlSeconds;
    const effectiveMaxRetries = Number.isInteger(maxRetries) && maxRetries > 0 ? maxRetries : risk.maxRetries;

    const paramsHash = computeParamsHash({ actionType, targetEntity, targetId, params });
    const ticketId = `hitl_${crypto.randomBytes(6).toString("hex")}`;

    const ticket = {
      ticketId,
      status: "pending_approval",
      actionType,
      targetEntity,
      targetId,
      actorId,
      justification,
      riskLevel: risk.riskLevel,
      riskReasons: risk.riskReasons,
      requiredApproverRole: risk.requiredApproverRole,
      requireSegregationOfDuties: risk.requireSegregationOfDuties,
      params: deepClone(params),
      paramsHash,
      beforeState: capturedBeforeState,
      afterState: null,
      createdAtMs: nowMs,
      createdAt: new Date(nowMs).toISOString(),
      ttlSeconds: effectiveTtl,
      expiresAtMs: nowMs + effectiveTtl * 1000,
      expiresAt: new Date(nowMs + effectiveTtl * 1000).toISOString(),
      retryCount: 0,
      maxRetries: effectiveMaxRetries,
      approval: null,
      execution: null,
      rollback: null
    };

    this.tickets.set(ticketId, ticket);

    const auditEntry = this._appendAudit("PROPOSE_WRITE", ticketId, actorId, {
      actionType,
      targetEntity,
      targetId,
      riskLevel: ticket.riskLevel,
      paramsHash,
      beforeStateHash: sha256Hex(canonicalStringify(capturedBeforeState)),
      expiresAt: ticket.expiresAt,
      maxRetries: ticket.maxRetries
    });

    return {
      ticketId: ticket.ticketId,
      status: ticket.status,
      riskLevel: ticket.riskLevel,
      riskReasons: ticket.riskReasons,
      requiredApproverRole: ticket.requiredApproverRole,
      paramsHash: ticket.paramsHash,
      beforeState: deepClone(ticket.beforeState),
      createdAt: ticket.createdAt,
      expiresAt: ticket.expiresAt,
      retryBudget: { used: ticket.retryCount, max: ticket.maxRetries },
      auditSequence: auditEntry.sequence,
      auditEntryHash: auditEntry.entryHash
    };
  }

  decideApproval({ ticketId, approverId, decision, comment = "", approverRole = "human_approver" }) {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) {
      throw new HitlGateError(`Approval ticket not found: ${ticketId}`, "TICKET_NOT_FOUND");
    }
    if (ticket.status !== "pending_approval") {
      throw new HitlGateError(
        `Ticket ${ticketId} cannot be decided in status '${ticket.status}'`,
        "INVALID_TICKET_STATE",
        { status: ticket.status }
      );
    }

    const nowMs = this.clock();
    if (nowMs > ticket.expiresAtMs) {
      ticket.status = "expired";
      this._appendAudit("APPROVAL_EXPIRED", ticketId, approverId, {
        expiredAt: ticket.expiresAt
      });
      throw new HitlGateError(`Ticket ${ticketId} expired at ${ticket.expiresAt}`, "TICKET_EXPIRED");
    }

    if (ticket.requireSegregationOfDuties && approverId === ticket.actorId) {
      this._appendAudit("SOD_VIOLATION_BLOCKED", ticketId, approverId, {
        requesterId: ticket.actorId,
        riskLevel: ticket.riskLevel
      });
      throw new HitlGateError(
        `Segregation of duties violation: requester '${ticket.actorId}' cannot self-approve ${ticket.riskLevel}-risk write action`,
        "SOD_VIOLATION"
      );
    }

    if (decision !== "approve" && decision !== "reject") {
      throw new HitlGateError("decision must be 'approve' or 'reject'", "INVALID_DECISION");
    }

    ticket.status = decision === "approve" ? "approved" : "rejected";
    ticket.approval = {
      approverId,
      approverRole,
      decision,
      comment,
      decidedAt: new Date(nowMs).toISOString()
    };

    const auditEntry = this._appendAudit("APPROVAL_DECISION", ticketId, approverId, {
      decision,
      approverRole,
      comment,
      paramsHash: ticket.paramsHash
    });

    return {
      ticketId: ticket.ticketId,
      status: ticket.status,
      approval: deepClone(ticket.approval),
      paramsHash: ticket.paramsHash,
      expiresAt: ticket.expiresAt,
      auditSequence: auditEntry.sequence,
      auditEntryHash: auditEntry.entryHash
    };
  }

  executeApprovedAction({
    ticketId,
    executorId,
    params,
    actionType = undefined,
    targetEntity = undefined,
    targetId = undefined,
    simulateFailure = false
  }) {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) {
      throw new HitlGateError(`Approval ticket not found: ${ticketId}`, "TICKET_NOT_FOUND");
    }

    if (ticket.status === "circuit_open") {
      throw new HitlGateError(
        `Retry circuit breaker is OPEN for ticket ${ticketId} (${ticket.retryCount}/${ticket.maxRetries} retries exhausted)`,
        "CIRCUIT_BREAKER_OPEN",
        { retryCount: ticket.retryCount, maxRetries: ticket.maxRetries }
      );
    }

    if (ticket.status !== "approved") {
      this._appendAudit("EXECUTION_BLOCKED_STATE", ticketId, executorId, {
        currentStatus: ticket.status
      });
      throw new HitlGateError(
        `Execution blocked: ticket ${ticketId} is in status '${ticket.status}', expected 'approved'`,
        "NOT_APPROVED",
        { status: ticket.status }
      );
    }

    const nowMs = this.clock();
    if (nowMs > ticket.expiresAtMs) {
      ticket.status = "expired";
      this._appendAudit("TTL_EXPIRED_BLOCKED", ticketId, executorId, {
        expiresAt: ticket.expiresAt,
        attemptedAt: new Date(nowMs).toISOString()
      });
      throw new HitlGateError(
        `Execution blocked: approval ticket ${ticketId} expired at ${ticket.expiresAt}`,
        "TICKET_EXPIRED",
        { expiresAt: ticket.expiresAt }
      );
    }

    const effectiveActionType = actionType ?? ticket.actionType;
    const effectiveTargetEntity = targetEntity ?? ticket.targetEntity;
    const effectiveTargetId = targetId ?? ticket.targetId;
    const submittedHash = computeParamsHash({
      actionType: effectiveActionType,
      targetEntity: effectiveTargetEntity,
      targetId: effectiveTargetId,
      params
    });

    if (submittedHash !== ticket.paramsHash) {
      this._appendAudit("TOCTOU_TAMPER_BLOCKED", ticketId, executorId, {
        expectedParamsHash: ticket.paramsHash,
        submittedParamsHash: submittedHash
      });
      throw new HitlGateError(
        "Execution blocked: TOCTOU parameter tampering detected (canonical SHA-256 paramsHash mismatch)",
        "TOCTOU_PARAMS_MISMATCH",
        {
          expectedParamsHash: ticket.paramsHash,
          submittedParamsHash: submittedHash
        }
      );
    }

    if (simulateFailure) {
      ticket.retryCount += 1;
      const tripped = ticket.retryCount >= ticket.maxRetries;
      if (tripped) {
        ticket.status = "circuit_open";
      }
      this._appendAudit(
        tripped ? "CIRCUIT_BREAKER_TRIPPED" : "EXECUTION_RETRY_FAILED",
        ticketId,
        executorId,
        {
          retryCount: ticket.retryCount,
          maxRetries: ticket.maxRetries,
          circuitOpen: tripped
        }
      );
      throw new HitlGateError(
        tripped
          ? `Execution failed and tripped retry circuit breaker (${ticket.retryCount}/${ticket.maxRetries})`
          : `Transient write failure (${ticket.retryCount}/${ticket.maxRetries} retries used)`,
        tripped ? "CIRCUIT_BREAKER_TRIPPED" : "EXECUTION_TRANSIENT_FAILURE",
        {
          retryCount: ticket.retryCount,
          maxRetries: ticket.maxRetries,
          circuitOpen: tripped
        }
      );
    }

    const key = this._entityKey(ticket.targetEntity, ticket.targetId);
    let nextState;
    if (ticket.actionType === "delete_record") {
      this.store.delete(key);
      nextState = null;
    } else {
      const current = this.store.has(key) ? deepClone(this.store.get(key)) : {};
      const patch =
        params.patch && typeof params.patch === "object" && !Array.isArray(params.patch)
          ? params.patch
          : params;
      nextState = { ...current, ...deepClone(patch) };
      this.store.set(key, deepClone(nextState));
    }

    ticket.afterState = deepClone(nextState);
    ticket.status = "executed";
    ticket.execution = {
      executorId,
      executedAt: new Date(nowMs).toISOString(),
      verifiedParamsHash: submittedHash
    };

    const auditEntry = this._appendAudit("EXECUTE_WRITE", ticketId, executorId, {
      actionType: ticket.actionType,
      targetEntity: ticket.targetEntity,
      targetId: ticket.targetId,
      paramsHash: submittedHash,
      afterStateHash: sha256Hex(canonicalStringify(nextState))
    });

    return {
      ticketId: ticket.ticketId,
      status: ticket.status,
      verifiedParamsHash: submittedHash,
      beforeState: deepClone(ticket.beforeState),
      afterState: deepClone(ticket.afterState),
      execution: deepClone(ticket.execution),
      auditSequence: auditEntry.sequence,
      auditEntryHash: auditEntry.entryHash
    };
  }

  rollbackAction({ ticketId, operatorId, reason = "manual_rollback" }) {
    const ticket = this.tickets.get(ticketId);
    if (!ticket) {
      throw new HitlGateError(`Approval ticket not found: ${ticketId}`, "TICKET_NOT_FOUND");
    }
    if (ticket.status !== "executed") {
      throw new HitlGateError(
        `Rollback requires status 'executed', current status is '${ticket.status}'`,
        "ROLLBACK_INVALID_STATE",
        { status: ticket.status }
      );
    }

    const key = this._entityKey(ticket.targetEntity, ticket.targetId);
    if (ticket.beforeState === null) {
      this.store.delete(key);
    } else {
      this.store.set(key, deepClone(ticket.beforeState));
    }

    const restoredState = this.getEntityState(ticket.targetEntity, ticket.targetId);
    const nowMs = this.clock();
    ticket.status = "rolled_back";
    ticket.rollback = {
      operatorId,
      reason,
      rolledBackAt: new Date(nowMs).toISOString()
    };

    const auditEntry = this._appendAudit("ROLLBACK_WRITE", ticketId, operatorId, {
      targetEntity: ticket.targetEntity,
      targetId: ticket.targetId,
      reason,
      restoredStateHash: sha256Hex(canonicalStringify(restoredState))
    });

    return {
      ticketId: ticket.ticketId,
      status: ticket.status,
      restoredState,
      rollback: deepClone(ticket.rollback),
      auditSequence: auditEntry.sequence,
      auditEntryHash: auditEntry.entryHash
    };
  }

  verifyAuditChain(entries = undefined) {
    const targetChain = entries === undefined ? this.auditChain : entries;
    return verifyAuditChain(targetChain);
  }

  getAuditSnapshot(limit = 50) {
    const slice = this.auditChain.slice(-limit);
    const verification = this.verifyAuditChain();
    return {
      generatedAt: new Date(this.clock()).toISOString(),
      chainIntegrity: verification,
      activeTicketCount: this.tickets.size,
      latestEntries: deepClone(slice)
    };
  }
}
