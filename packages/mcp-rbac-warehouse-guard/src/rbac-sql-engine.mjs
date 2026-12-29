const SAFE_SCOPE_VALUE_RE = /^[A-Za-z0-9_-]{1,64}$/;

export const WAREHOUSE_SCHEMA = Object.freeze({
  policyVersion: "rbac-warehouse-v1.0.0",
  defaultEffect: "DENY",
  layerOrder: ["org", "object", "field", "record", "action"],
  orgs: {
    org_hq: { name: "Headquarters Analytics & Governance", regions: ["EAST", "SOUTH", "NORTH"] },
    org_east_region: { name: "East Region Operations", regions: ["EAST"] },
    org_south_region: { name: "South Region Operations", regions: ["SOUTH"] },
    org_north_region: { name: "North Region Operations", regions: ["NORTH"] },
    org_after_sales: { name: "Field Service & After-Sales", regions: ["EAST", "SOUTH", "NORTH"] }
  },
  tables: {
    fact_regional_sales: {
      description: "Desensitized regional order and revenue ledger for custom furniture and medical device distribution",
      columns: {
        order_id: { tier: "regional_operational" },
        order_date: { tier: "regional_operational" },
        region_id: { tier: "regional_operational" },
        owner_id: { tier: "regional_operational" },
        dealer_id: { tier: "regional_operational" },
        product_line: { tier: "regional_operational" },
        quantity: { tier: "regional_operational" },
        revenue_cny: { tier: "regional_operational" },
        unit_cost_raw: { tier: "restricted_margin" },
        net_margin_secret: { tier: "restricted_margin" },
        customer_phone_raw: { tier: "pii_contact" }
      }
    },
    dim_dealer_accounts: {
      description: "Regional distributor master table",
      columns: {
        dealer_id: { tier: "regional_operational" },
        dealer_name: { tier: "regional_operational" },
        region_id: { tier: "regional_operational" },
        tier: { tier: "regional_operational" },
        credit_limit: { tier: "regional_operational" },
        rebate_formula_secret: { tier: "restricted_margin" },
        legal_rep_id_raw: { tier: "pii_contact" }
      }
    },
    fact_after_sales_tickets: {
      description: "Installation, warranty, and field maintenance service tickets",
      columns: {
        ticket_id: { tier: "regional_operational" },
        archive_id: { tier: "regional_operational" },
        region_id: { tier: "regional_operational" },
        engineer_id: { tier: "regional_operational" },
        product_line: { tier: "regional_operational" },
        issue_category: { tier: "regional_operational" },
        resolution_hours: { tier: "regional_operational" },
        warranty_status: { tier: "regional_operational" },
        customer_phone_raw: { tier: "pii_contact" },
        internal_claim_cost: { tier: "restricted_margin" }
      }
    },
    fact_production_orders: {
      description: "Factory BOM manufacturing schedule and fulfillment tracking",
      columns: {
        prod_order_id: { tier: "regional_operational" },
        region_id: { tier: "regional_operational" },
        designer_id: { tier: "regional_operational" },
        bom_sku: { tier: "regional_operational" },
        schedule_date: { tier: "regional_operational" },
        status: { tier: "regional_operational" },
        factory_unit_cost: { tier: "restricted_margin" }
      }
    }
  },
  roles: {
    hq_bi_analyst: {
      allowedOrgs: ["org_hq", "org_east_region", "org_south_region", "org_north_region", "org_after_sales"],
      objectGrants: {
        fact_regional_sales: [
          "order_id", "order_date", "region_id", "owner_id", "dealer_id",
          "product_line", "quantity", "revenue_cny"
        ],
        dim_dealer_accounts: ["dealer_id", "dealer_name", "region_id", "tier", "credit_limit"],
        fact_after_sales_tickets: [
          "ticket_id", "archive_id", "region_id", "engineer_id",
          "product_line", "issue_category", "resolution_hours", "warranty_status"
        ],
        fact_production_orders: ["prod_order_id", "region_id", "designer_id", "bom_sku", "schedule_date", "status"]
      },
      recordScope: {
        requireRegionFilter: false,
        allowedRegions: ["EAST", "SOUTH", "NORTH"],
        requireOwnerFilter: false
      },
      allowedActions: ["read", "aggregate"]
    },
    east_regional_manager: {
      allowedOrgs: ["org_east_region"],
      objectGrants: {
        fact_regional_sales: [
          "order_id", "order_date", "region_id", "owner_id", "dealer_id",
          "product_line", "quantity", "revenue_cny"
        ],
        dim_dealer_accounts: ["dealer_id", "dealer_name", "region_id", "tier", "credit_limit"],
        fact_after_sales_tickets: [
          "ticket_id", "archive_id", "region_id", "engineer_id",
          "product_line", "issue_category", "resolution_hours", "warranty_status"
        ]
      },
      recordScope: {
        requireRegionFilter: true,
        allowedRegions: ["EAST"],
        requireOwnerFilter: false
      },
      allowedActions: ["read", "aggregate", "export"]
    },
    south_sales_rep: {
      allowedOrgs: ["org_south_region"],
      objectGrants: {
        fact_regional_sales: [
          "order_id", "order_date", "region_id", "owner_id",
          "dealer_id", "product_line", "quantity", "revenue_cny"
        ]
      },
      recordScope: {
        requireRegionFilter: true,
        allowedRegions: ["SOUTH"],
        requireOwnerFilter: true
      },
      allowedActions: ["read", "aggregate"]
    },
    after_sales_engineer: {
      allowedOrgs: ["org_after_sales"],
      objectGrants: {
        fact_after_sales_tickets: [
          "ticket_id", "archive_id", "region_id", "engineer_id",
          "product_line", "issue_category", "resolution_hours", "warranty_status"
        ],
        fact_production_orders: ["prod_order_id", "region_id", "bom_sku", "schedule_date", "status"]
      },
      recordScope: {
        requireRegionFilter: true,
        allowedRegionsFromSubject: true,
        requireOwnerFilter: false
      },
      allowedActions: ["read"]
    },
    compliance_auditor: {
      allowedOrgs: ["org_hq", "org_east_region", "org_south_region", "org_north_region", "org_after_sales"],
      objectGrants: {
        fact_regional_sales: [
          "order_id", "order_date", "region_id", "owner_id", "dealer_id",
          "product_line", "quantity", "revenue_cny", "unit_cost_raw"
        ],
        dim_dealer_accounts: ["dealer_id", "dealer_name", "region_id", "tier", "credit_limit"],
        fact_after_sales_tickets: [
          "ticket_id", "archive_id", "region_id", "engineer_id",
          "product_line", "issue_category", "resolution_hours", "warranty_status", "internal_claim_cost"
        ],
        fact_production_orders: [
          "prod_order_id", "region_id", "designer_id", "bom_sku", "schedule_date", "status", "factory_unit_cost"
        ]
      },
      recordScope: {
        requireRegionFilter: false,
        allowedRegions: ["EAST", "SOUTH", "NORTH"],
        requireOwnerFilter: false
      },
      allowedActions: ["read", "aggregate", "export"]
    }
  }
});

const BUSINESS_ARCHIVES = Object.freeze({
  "ARCH-2026-CF-0089": {
    archiveId: "ARCH-2026-CF-0089",
    industryExample: "Leading custom furniture enterprise whole-home cabinetry project",
    orgId: "org_east_region",
    regionId: "EAST",
    customerId: "cust_cf_5501",
    assignedAdvisorId: "adv_east_12",
    assignedDesignerId: "des_east_04",
    assignedEngineerId: "eng_east_09",
    sections: {
      order_summary: {
        projectCode: "PRJ-CF-2026-0089",
        region: "EAST",
        milestoneStatus: "installation_completed",
        handoverDate: "2026-11-18",
        productSeries: "Modular Solid-Wood Wardrobe & Kitchen Suite"
      },
      customer_contact_card: {
        contactName: "Zhao Min",
        phone: "13900139000",
        maskedPhone: "139****9000",
        maskedAddress: "Pudong District, Shanghai (*** redacted ***)",
        fullAddress: "Room 1204, Lane 428 Century Park Rd, Pudong, Shanghai"
      },
      design_blueprints_and_bom: {
        blueprintVersion: "CAD-v3.4",
        dimensionsSummary: "Main wardrobe 3200x2400x600mm; Island 2100x900x850mm",
        materials: ["E0 Multi-layer Birch", "Matte Lacquer Finish", "Soft-Close Hinge Series H4"],
        serviceableParts: ["Hinge H4-220", "Drawer Rail DR-500", "LED Driver 24V-60W"],
        factoryBomCostCny: 28400
      },
      installation_and_service_logs: {
        installTeam: "East Field Crew #3",
        acceptanceChecklistPassed: true,
        warrantyExpiresAt: "2031-11-18",
        publicLogs: [
          { date: "2026-11-16", note: "Cabinet frame aligned and leveled" },
          { date: "2026-11-18", note: "Customer sign-off completed" }
        ],
        diagnosticLogs: [
          { date: "2026-12-04", engineer: "eng_east_09", action: "Adjusted soft-close hinge torque on door #2" }
        ]
      },
      commercial_pricing_and_margin: {
        listQuoteCny: 76000,
        contractPriceCny: 71440,
        dealerRebatePct: 8.5,
        factoryGrossMarginPct: 41.2
      },
      internal_compliance_audit: {
        discountApprovalTicket: "hitl_92a1c4f01b22",
        approverId: "dir_east_09",
        auditStatus: "verified"
      }
    }
  },
  "ARCH-2026-MD-0042": {
    archiveId: "ARCH-2026-MD-0042",
    industryExample: "Medical device manufacturer regional diagnostic workstation installation archive",
    orgId: "org_south_region",
    regionId: "SOUTH",
    customerId: "cust_md_3108",
    assignedAdvisorId: "adv_south_03",
    assignedDesignerId: "des_south_02",
    assignedEngineerId: "eng_south_05",
    sections: {
      order_summary: {
        projectCode: "PRJ-MD-2026-0042",
        region: "SOUTH",
        milestoneStatus: "commissioning_verified",
        handoverDate: "2026-10-22",
        productSeries: "Imaging Diagnostic Console Series M7"
      },
      customer_contact_card: {
        contactName: "Dr. Sun Li",
        phone: "13700137000",
        maskedPhone: "137****7000",
        maskedAddress: "Tianhe District, Guangzhou (*** redacted ***)",
        fullAddress: "Biomedical Engineering Dept, No. 88 Tianhe North Rd, Guangzhou"
      },
      design_blueprints_and_bom: {
        blueprintVersion: "ROOM-SPEC-v2.1",
        dimensionsSummary: "Console bay 1800x1200mm; 220V isolated medical power circuit",
        materials: ["Medical-grade Shielded Harness", "Dual-arm Monitor Mount"],
        serviceableParts: ["Power Supply PSU-M7", "Cooling Fan Module CF-12", "Calibration Probe CP-4"],
        factoryBomCostCny: 142000
      },
      installation_and_service_logs: {
        installTeam: "South Clinical Field Team #1",
        acceptanceChecklistPassed: true,
        warrantyExpiresAt: "2029-10-22",
        publicLogs: [
          { date: "2026-10-20", note: "Hardware mounted and electrical safety test passed" },
          { date: "2026-10-22", note: "Site acceptance certificate issued" }
        ],
        diagnosticLogs: [
          { date: "2026-12-10", engineer: "eng_south_05", action: "Routine quarterly calibration verified within tolerance" }
        ]
      },
      commercial_pricing_and_margin: {
        listQuoteCny: 360000,
        contractPriceCny: 332000,
        dealerRebatePct: 6.0,
        factoryGrossMarginPct: 48.5
      },
      internal_compliance_audit: {
        discountApprovalTicket: "hitl_44d9e8a710bc",
        approverId: "vp_finance_01",
        auditStatus: "verified"
      }
    }
  }
});

const FORBIDDEN_SQL_KEYWORDS = new Set([
  "DROP", "DELETE", "UPDATE", "INSERT", "ALTER", "TRUNCATE", "CREATE",
  "GRANT", "REVOKE", "MERGE", "EXEC", "EXECUTE", "CALL", "COPY",
  "INTO", "OUTFILE", "DUMPFILE", "LOAD", "REPLACE", "SET", "ATTACH",
  "DETACH", "PRAGMA", "VACUUM", "REINDEX"
]);

const SET_OPERATION_KEYWORDS = new Set(["UNION", "INTERSECT", "EXCEPT"]);

const SQL_KEYWORDS = new Set([
  "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "IN", "IS", "NULL", "TRUE", "FALSE",
  "AS", "ON", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "OUTER", "CROSS",
  "GROUP", "BY", "HAVING", "ORDER", "ASC", "DESC", "LIMIT", "OFFSET", "DISTINCT",
  "CASE", "WHEN", "THEN", "ELSE", "END", "BETWEEN", "LIKE", "ILIKE", "EXISTS",
  "COUNT", "SUM", "AVG", "MIN", "MAX", "COALESCE", "CAST", "ROUND", "DATE_TRUNC",
  "WITH", "OVER", "PARTITION", "ROW_NUMBER", "RANK", "DENSE_RANK",
  ...FORBIDDEN_SQL_KEYWORDS,
  ...SET_OPERATION_KEYWORDS
]);

function resolveAllowedRegions(rolePolicy, subject) {
  if (rolePolicy.recordScope.allowedRegionsFromSubject) {
    return subject.regionId ? [String(subject.regionId).toUpperCase()] : [];
  }
  return rolePolicy.recordScope.allowedRegions || [];
}

export function checkFiveLayerAccess({ subject, target }) {
  const layers = [];
  const roleName = subject?.role;
  const rolePolicy = roleName ? WAREHOUSE_SCHEMA.roles[roleName] : null;

  if (!rolePolicy) {
    return {
      policyVersion: WAREHOUSE_SCHEMA.policyVersion,
      decision: "DENY",
      deniedAtLayer: "org",
      layers: [
        {
          layer: "org",
          passed: false,
          rule: "default_deny_unknown_role",
          reason: `Unknown or unassigned role '${roleName || ""}' denied by default-deny policy`
        }
      ]
    };
  }

  // Layer 1: Organization boundary
  const targetOrg = target?.orgId || subject?.orgId;
  const orgAllowed =
    Boolean(targetOrg) &&
    rolePolicy.allowedOrgs.includes(targetOrg) &&
    (!subject.orgId || rolePolicy.allowedOrgs.includes(subject.orgId));

  layers.push({
    layer: "org",
    passed: orgAllowed,
    rule: "org_tenant_boundary",
    reason: orgAllowed
      ? `Role '${roleName}' is authorized within org '${targetOrg}'`
      : `Role '${roleName}' cannot access org '${targetOrg || "unspecified"}' (allowed: ${rolePolicy.allowedOrgs.join(", ")})`
  });

  // Layer 2: Object (table) boundary
  const targetObject = target?.object;
  const allowedFieldsForObj = targetObject ? rolePolicy.objectGrants[targetObject] : undefined;
  const objectAllowed = Boolean(allowedFieldsForObj);
  layers.push({
    layer: "object",
    passed: objectAllowed,
    rule: "object_grant_allowlist",
    reason: objectAllowed
      ? `Role '${roleName}' holds explicit grant on object '${targetObject}'`
      : `Role '${roleName}' has no grant on object '${targetObject || "unspecified"}'`
  });

  // Layer 3: Field (column) boundary
  const requestedFields = Array.isArray(target?.fields) ? target.fields : [];
  let fieldAllowed = false;
  let forbiddenFields = [];
  if (!objectAllowed) {
    fieldAllowed = false;
  } else if (requestedFields.length === 0) {
    fieldAllowed = false;
    forbiddenFields = ["<none_specified_wildcard_denied>"];
  } else {
    forbiddenFields = requestedFields.filter(
      (f) => f === "*" || !allowedFieldsForObj.includes(f)
    );
    fieldAllowed = forbiddenFields.length === 0;
  }
  layers.push({
    layer: "field",
    passed: fieldAllowed,
    rule: "field_column_allowlist",
    reason: fieldAllowed
      ? `All requested fields [${requestedFields.join(", ")}] are explicitly permitted`
      : `Blocked unauthorized or wildcard fields: [${forbiddenFields.join(", ")}]`
  });

  // Layer 4: Record (row-level ABAC) boundary
  const record = target?.record || {};
  const allowedRegions = resolveAllowedRegions(rolePolicy, subject);
  const recordErrors = [];
  if (rolePolicy.recordScope.requireRegionFilter) {
    const recRegion = record.region_id ? String(record.region_id).toUpperCase() : null;
    if (!recRegion || !allowedRegions.includes(recRegion)) {
      recordErrors.push(
        `Record region_id '${recRegion || "missing"}' is outside allowed regions [${allowedRegions.join(", ")}]`
      );
    }
  }
  if (rolePolicy.recordScope.requireOwnerFilter) {
    if (!record.owner_id || record.owner_id !== subject.userId) {
      recordErrors.push(
        `Record owner_id '${record.owner_id || "missing"}' does not match subject userId '${subject.userId || "missing"}'`
      );
    }
  }
  const recordAllowed = recordErrors.length === 0;
  layers.push({
    layer: "record",
    passed: recordAllowed,
    rule: "record_partition_scope",
    reason: recordAllowed
      ? "Record partition attributes satisfy role row-level scope"
      : recordErrors.join("; ")
  });

  // Layer 5: Action boundary
  const action = String(target?.action || "").toLowerCase();
  const actionAllowed = rolePolicy.allowedActions.includes(action);
  layers.push({
    layer: "action",
    passed: actionAllowed,
    rule: "action_verb_allowlist",
    reason: actionAllowed
      ? `Action '${action}' is permitted for role '${roleName}'`
      : `Action '${action || "unspecified"}' denied (allowed actions: ${rolePolicy.allowedActions.join(", ")})`
  });

  const firstDenied = layers.find((l) => !l.passed);
  return {
    policyVersion: WAREHOUSE_SCHEMA.policyVersion,
    subject: {
      userId: subject.userId || null,
      role: roleName,
      orgId: subject.orgId || null,
      regionId: subject.regionId || null
    },
    target: {
      orgId: targetOrg || null,
      object: targetObject || null,
      fields: requestedFields,
      action
    },
    decision: firstDenied ? "DENY" : "ALLOW",
    deniedAtLayer: firstDenied ? firstDenied.layer : null,
    layers
  };
}

export function tokenizeSql(sql) {
  const tokens = [];
  const input = String(sql || "");
  let i = 0;

  while (i < input.length) {
    const ch = input[i];

    if (/\s/.test(ch)) {
      i += 1;
      continue;
    }

    // Line comment --
    if (ch === "-" && input[i + 1] === "-") {
      const start = i;
      i += 2;
      while (i < input.length && input[i] !== "\n") i += 1;
      tokens.push({ type: "comment", value: input.slice(start, i), start, end: i });
      continue;
    }

    // Block comment /* ... */
    if (ch === "/" && input[i + 1] === "*") {
      const start = i;
      i += 2;
      while (i < input.length && !(input[i] === "*" && input[i + 1] === "/")) i += 1;
      i = Math.min(input.length, i + 2);
      tokens.push({ type: "comment", value: input.slice(start, i), start, end: i });
      continue;
    }

    // Single-quoted string literal
    if (ch === "'") {
      const start = i;
      i += 1;
      let val = "";
      while (i < input.length) {
        if (input[i] === "'" && input[i + 1] === "'") {
          val += "'";
          i += 2;
        } else if (input[i] === "'") {
          i += 1;
          break;
        } else {
          val += input[i];
          i += 1;
        }
      }
      tokens.push({ type: "string", value: val, raw: input.slice(start, i), start, end: i });
      continue;
    }

    // Quoted identifier ("..." or `...`)
    if (ch === '"' || ch === "`") {
      const quote = ch;
      const start = i;
      i += 1;
      let val = "";
      while (i < input.length && input[i] !== quote) {
        val += input[i];
        i += 1;
      }
      i = Math.min(input.length, i + 1);
      tokens.push({ type: "ident", value: val, raw: input.slice(start, i), start, end: i });
      continue;
    }

    // Two-character comparison operators
    const two = input.slice(i, i + 2);
    if (two === "!=" || two === "<>" || two === "<=" || two === ">=") {
      tokens.push({ type: "op", value: two, start: i, end: i + 2 });
      i += 2;
      continue;
    }

    // Single-character punctuation / operators
    if ("=<>*,;().+-/".includes(ch)) {
      tokens.push({ type: "punct", value: ch, start: i, end: i + 1 });
      i += 1;
      continue;
    }

    // Number literal
    if (/[0-9]/.test(ch)) {
      const start = i;
      while (i < input.length && /[0-9.]/.test(input[i])) i += 1;
      tokens.push({ type: "number", value: input.slice(start, i), start, end: i });
      continue;
    }

    // Identifier or keyword
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < input.length && /[A-Za-z0-9_$]/.test(input[i])) i += 1;
      const word = input.slice(start, i);
      const upper = word.toUpperCase();
      tokens.push({
        type: SQL_KEYWORDS.has(upper) ? "keyword" : "ident",
        value: word,
        upper,
        start,
        end: i
      });
      continue;
    }

    tokens.push({ type: "unknown", value: ch, start: i, end: i + 1 });
    i += 1;
  }

  return tokens;
}

function getAllKnownColumns() {
  const cols = new Set();
  for (const tableDef of Object.values(WAREHOUSE_SCHEMA.tables)) {
    for (const col of Object.keys(tableDef.columns)) {
      cols.add(col.toLowerCase());
    }
  }
  return cols;
}

const ALL_KNOWN_COLUMNS = getAllKnownColumns();

export function validateSqlQuery({ sql, subject, requireExplicitScope = true }) {
  const violations = [];
  const roleName = subject?.role;
  const rolePolicy = roleName ? WAREHOUSE_SCHEMA.roles[roleName] : null;

  if (!rolePolicy) {
    return {
      allowed: false,
      violations: [
        {
          code: "UNKNOWN_ROLE",
          severity: "critical",
          message: `Role '${roleName || ""}' is not registered in 5-layer RBAC policy`
        }
      ],
      parsedMetadata: { tables: [], columns: [], hasWhere: false }
    };
  }

  if (typeof sql !== "string" || sql.trim().length === 0) {
    return {
      allowed: false,
      violations: [
        {
          code: "EMPTY_SQL",
          severity: "high",
          message: "SQL query string must be non-empty"
        }
      ],
      parsedMetadata: { tables: [], columns: [], hasWhere: false }
    };
  }

  const rawTokens = tokenizeSql(sql);

  // 1. Block SQL comments (common injection smuggling vector)
  const comments = rawTokens.filter((t) => t.type === "comment");
  if (comments.length > 0) {
    violations.push({
      code: "SQL_COMMENT_BLOCKED",
      severity: "critical",
      message: "SQL comments (-- or /* */) are prohibited in analytics queries",
      fragment: comments[0].value
    });
  }

  const tokens = rawTokens.filter((t) => t.type !== "comment");
  if (tokens.length === 0) {
    violations.push({
      code: "EMPTY_SQL",
      severity: "high",
      message: "SQL contains no executable statements"
    });
    return { allowed: false, violations, parsedMetadata: { tables: [], columns: [], hasWhere: false } };
  }

  // 2. Block multi-statement queries
  const semicolonIndices = tokens
    .map((t, idx) => (t.type === "punct" && t.value === ";" ? idx : -1))
    .filter((idx) => idx !== -1);
  if (semicolonIndices.some((idx) => idx < tokens.length - 1)) {
    violations.push({
      code: "MULTI_STATEMENT_BLOCKED",
      severity: "critical",
      message: "Multiple semicolon-delimited SQL statements are blocked"
    });
  }

  // Strip a single trailing semicolon for inspection.
  const activeTokens =
    tokens[tokens.length - 1]?.type === "punct" && tokens[tokens.length - 1].value === ";"
      ? tokens.slice(0, -1)
      : tokens;

  // 3. Enforce read-only SELECT start + ban DDL/DML keywords anywhere
  const firstUpper = activeTokens[0]?.upper || "";
  if (firstUpper !== "SELECT") {
    violations.push({
      code: "DDL_DML_BLOCKED",
      severity: "critical",
      message: `Only read-only SELECT statements are allowed; found '${activeTokens[0]?.value || ""}'`
    });
  }

  for (const t of activeTokens) {
    if (t.type === "keyword" && FORBIDDEN_SQL_KEYWORDS.has(t.upper)) {
      violations.push({
        code: "DDL_DML_BLOCKED",
        severity: "critical",
        message: `Forbidden DDL/DML/admin keyword '${t.upper}' detected`,
        fragment: t.value
      });
    }
    if (t.type === "keyword" && SET_OPERATION_KEYWORDS.has(t.upper)) {
      violations.push({
        code: "SET_OPERATION_BLOCKED",
        severity: "critical",
        message: `Set operation '${t.upper}' is blocked to prevent cross-table data exfiltration`,
        fragment: t.value
      });
    }
  }

  // 4. Block wildcard projection (SELECT * or alias.*), while allowing COUNT(*)
  for (let i = 0; i < activeTokens.length; i += 1) {
    const t = activeTokens[i];
    if (t.type === "punct" && t.value === "*") {
      const prev = activeTokens[i - 1];
      const prev2 = activeTokens[i - 2];
      const next = activeTokens[i + 1];
      const isCountStar =
        prev?.value === "(" &&
        next?.value === ")" &&
        prev2?.upper === "COUNT";
      const isMultiplication =
        prev &&
        (prev.type === "ident" || prev.type === "number" || prev.value === ")") &&
        next &&
        (next.type === "ident" || next.type === "number" || next.value === "(");

      if (!isCountStar && !isMultiplication) {
        violations.push({
          code: "WILDCARD_PROJECTION_BLOCKED",
          severity: "high",
          message: "Wildcard column projection (SELECT * or table.*) is forbidden; enumerate authorized columns explicitly"
        });
      }
    }
  }

  // 5. Detect SQL tautologies (OR 1=1, OR 'a'='a', OR TRUE, OR 2>1, WHERE 1=1)
  for (let i = 0; i < activeTokens.length; i += 1) {
    const t = activeTokens[i];
    const next1 = activeTokens[i + 1];
    const next2 = activeTokens[i + 2];
    const next3 = activeTokens[i + 3];

    if (t.type === "keyword" && t.upper === "OR") {
      if (next1?.upper === "TRUE") {
        violations.push({
          code: "SQL_TAUTOLOGY_BLOCKED",
          severity: "critical",
          message: "SQL tautology 'OR TRUE' detected",
          fragment: "OR TRUE"
        });
      }
      if (
        next1 &&
        next2 &&
        next3 &&
        (next1.type === "number" || next1.type === "string") &&
        next3.type === next1.type
      ) {
        const op = next2.value;
        const eqSame = op === "=" && next1.value === next3.value;
        const numTrue =
          next1.type === "number" &&
          ((op === ">" && Number(next1.value) > Number(next3.value)) ||
            (op === "<" && Number(next1.value) < Number(next3.value)) ||
            ((op === "!=" || op === "<>") && Number(next1.value) !== Number(next3.value)));
        if (eqSame || numTrue) {
          violations.push({
            code: "SQL_TAUTOLOGY_BLOCKED",
            severity: "critical",
            message: `SQL tautology '${t.value} ${next1.raw || next1.value} ${op} ${next3.raw || next3.value}' detected`,
            fragment: `${t.value} ${next1.raw || next1.value}${op}${next3.raw || next3.value}`
          });
        }
      }
    }

    // Standalone constant equality inside WHERE (e.g., WHERE 1=1)
    if (
      (t.type === "number" || t.type === "string") &&
      next1?.value === "=" &&
      next2?.type === t.type &&
      next2.value === t.value
    ) {
      const alreadyFlagged = violations.some((v) => v.code === "SQL_TAUTOLOGY_BLOCKED");
      if (!alreadyFlagged) {
        violations.push({
          code: "SQL_TAUTOLOGY_BLOCKED",
          severity: "critical",
          message: `Constant tautology '${t.raw || t.value} = ${next2.raw || next2.value}' detected`
        });
      }
    }
  }

  // 6. Extract referenced tables (FROM / JOIN) & table aliases
  const tableRefs = [];
  const tableAliases = new Set();
  for (let i = 0; i < activeTokens.length; i += 1) {
    const t = activeTokens[i];
    if (t.type === "keyword" && (t.upper === "FROM" || t.upper === "JOIN")) {
      const target = activeTokens[i + 1];
      if (target && target.type === "ident") {
        const tableName = target.value.toLowerCase();
        let alias = null;
        let replaceEnd = target.end;
        const afterTarget = activeTokens[i + 2];
        const afterAs = activeTokens[i + 3];
        if (afterTarget?.type === "keyword" && afterTarget.upper === "AS" && afterAs?.type === "ident") {
          alias = afterAs.value;
          replaceEnd = afterAs.end;
          tableAliases.add(alias.toLowerCase());
        } else if (afterTarget?.type === "ident") {
          alias = afterTarget.value;
          replaceEnd = afterTarget.end;
          tableAliases.add(alias.toLowerCase());
        }
        tableRefs.push({
          tableName,
          alias,
          start: target.start,
          end: replaceEnd
        });
      }
    }
  }

  const uniqueTables = [...new Set(tableRefs.map((r) => r.tableName))];
  if (uniqueTables.length === 0) {
    violations.push({
      code: "MISSING_FROM_TABLE",
      severity: "high",
      message: "Query must reference an authorized warehouse table in FROM clause"
    });
  }

  const allowedColumnsAcrossQuery = new Set();
  for (const tbl of uniqueTables) {
    if (!WAREHOUSE_SCHEMA.tables[tbl]) {
      violations.push({
        code: "UNKNOWN_TABLE",
        severity: "high",
        message: `Table '${tbl}' is not registered in warehouse schema`
      });
      continue;
    }
    const grant = rolePolicy.objectGrants[tbl];
    if (!grant) {
      violations.push({
        code: "UNAUTHORIZED_TABLE_ACCESS",
        severity: "critical",
        message: `Role '${roleName}' is denied access to table '${tbl}'`
      });
    } else {
      for (const col of grant) {
        allowedColumnsAcrossQuery.add(col.toLowerCase());
      }
    }
  }

  // 7. Extract referenced columns and enforce 5-layer field allowlist
  const selectAliases = new Set();
  for (let i = 0; i < activeTokens.length - 1; i += 1) {
    if (activeTokens[i].type === "keyword" && activeTokens[i].upper === "AS" && activeTokens[i + 1].type === "ident") {
      selectAliases.add(activeTokens[i + 1].value.toLowerCase());
    }
  }

  const referencedColumns = new Set();
  const tableNameSet = new Set(uniqueTables);
  for (let i = 0; i < activeTokens.length; i += 1) {
    const t = activeTokens[i];
    if (t.type !== "ident") continue;
    const prev = activeTokens[i - 1];
    const next = activeTokens[i + 1];
    const lower = t.value.toLowerCase();

    // Skip table names after FROM/JOIN, aliases after AS, and table qualifiers before '.'
    if (prev?.type === "keyword" && (prev.upper === "FROM" || prev.upper === "JOIN" || prev.upper === "AS")) {
      continue;
    }
    if (next?.type === "punct" && next.value === ".") {
      continue;
    }
    if (tableNameSet.has(lower) || tableAliases.has(lower)) {
      continue;
    }
    if (selectAliases.has(lower) && !ALL_KNOWN_COLUMNS.has(lower)) {
      continue;
    }

    referencedColumns.add(lower);
    if (ALL_KNOWN_COLUMNS.has(lower) && uniqueTables.length > 0 && !allowedColumnsAcrossQuery.has(lower)) {
      violations.push({
        code: "FORBIDDEN_COLUMN_ACCESS",
        severity: "critical",
        message: `Role '${roleName}' is denied access to restricted column '${t.value}'`,
        fragment: t.value
      });
    }
  }

  // 8. Analyze WHERE clause for region_id & owner_id scope tampering or omission
  const whereIndex = activeTokens.findIndex((t) => t.type === "keyword" && t.upper === "WHERE");
  const hasWhere = whereIndex !== -1;
  const whereEndCandidates = activeTokens
    .map((t, idx) =>
      idx > whereIndex &&
      t.type === "keyword" &&
      (t.upper === "GROUP" || t.upper === "ORDER" || t.upper === "LIMIT" || t.upper === "HAVING")
        ? idx
        : -1
    )
    .filter((idx) => idx !== -1);
  const whereEnd = whereEndCandidates.length > 0 ? whereEndCandidates[0] : activeTokens.length;
  const whereTokens = hasWhere ? activeTokens.slice(whereIndex + 1, whereEnd) : [];

  const allowedRegions = resolveAllowedRegions(rolePolicy, subject);
  const regionPredicates = [];
  const ownerPredicates = [];
  let whereHasTopLevelOr = false;
  let parenDepth = 0;

  for (let i = 0; i < whereTokens.length; i += 1) {
    const t = whereTokens[i];
    if (t.value === "(") parenDepth += 1;
    if (t.value === ")") parenDepth = Math.max(0, parenDepth - 1);
    if (parenDepth === 0 && t.type === "keyword" && t.upper === "OR") {
      whereHasTopLevelOr = true;
    }

    if (t.type === "ident" && t.value.toLowerCase() === "region_id") {
      const opTok = whereTokens[i + 1];
      const valTok = whereTokens[i + 2];

      if (opTok?.value === "=" && valTok?.type === "string") {
        const regionVal = valTok.value.toUpperCase();
        regionPredicates.push({ op: "=", value: regionVal });
        if (rolePolicy.recordScope.requireRegionFilter && !allowedRegions.includes(regionVal)) {
          violations.push({
            code: "CROSS_REGION_TAMPERING_BLOCKED",
            severity: "critical",
            message: `Cross-region filter tampering: role '${roleName}' attempted region_id = '${regionVal}' (allowed: [${allowedRegions.join(", ")}])`,
            fragment: `region_id = '${valTok.value}'`
          });
        }
      } else if (opTok?.value === "!=" || opTok?.value === "<>" || opTok?.upper === "NOT" || opTok?.upper === "LIKE") {
        if (rolePolicy.recordScope.requireRegionFilter) {
          violations.push({
            code: "CROSS_REGION_TAMPERING_BLOCKED",
            severity: "critical",
            message: `Negated or wildcard region_id operator '${opTok.value}' is forbidden for region-scoped role '${roleName}'`
          });
        }
      } else if (opTok?.upper === "IN" && whereTokens[i + 2]?.value === "(") {
        const inVals = [];
        let j = i + 3;
        while (j < whereTokens.length && whereTokens[j].value !== ")") {
          if (whereTokens[j].type === "string") {
            inVals.push(whereTokens[j].value.toUpperCase());
          }
          j += 1;
        }
        regionPredicates.push({ op: "IN", values: inVals });
        if (
          rolePolicy.recordScope.requireRegionFilter &&
          (inVals.length === 0 || inVals.some((r) => !allowedRegions.includes(r)))
        ) {
          violations.push({
            code: "CROSS_REGION_TAMPERING_BLOCKED",
            severity: "critical",
            message: `Cross-region IN clause [${inVals.join(", ")}] exceeds allowed regions [${allowedRegions.join(", ")}]`
          });
        }
      }
    }

    if (t.type === "ident" && t.value.toLowerCase() === "owner_id") {
      const opTok = whereTokens[i + 1];
      const valTok = whereTokens[i + 2];
      if (opTok?.value === "=" && valTok?.type === "string") {
        ownerPredicates.push({ op: "=", value: valTok.value });
        if (rolePolicy.recordScope.requireOwnerFilter && valTok.value !== subject.userId) {
          violations.push({
            code: "CROSS_OWNER_TAMPERING_BLOCKED",
            severity: "critical",
            message: `Cross-owner filter tampering: attempted owner_id = '${valTok.value}', expected '${subject.userId}'`
          });
        }
      } else if (rolePolicy.recordScope.requireOwnerFilter && (opTok?.value === "!=" || opTok?.value === "<>" || opTok?.upper === "NOT")) {
        violations.push({
          code: "CROSS_OWNER_TAMPERING_BLOCKED",
          severity: "critical",
          message: `Negated owner_id predicate is forbidden for owner-scoped role '${roleName}'`
        });
      }
    }
  }

  if (whereHasTopLevelOr && (rolePolicy.recordScope.requireRegionFilter || rolePolicy.recordScope.requireOwnerFilter)) {
    violations.push({
      code: "OR_SCOPE_BYPASS_BLOCKED",
      severity: "critical",
      message: "Top-level OR in WHERE clause is blocked for scoped roles to prevent partition filter bypass"
    });
  }

  if (requireExplicitScope) {
    if (rolePolicy.recordScope.requireRegionFilter) {
      const hasValidRegionEq = regionPredicates.some(
        (p) =>
          (p.op === "=" && allowedRegions.includes(p.value)) ||
          (p.op === "IN" && p.values.length > 0 && p.values.every((r) => allowedRegions.includes(r)))
      );
      if (!hasValidRegionEq) {
        violations.push({
          code: "MISSING_MANDATORY_REGION_FILTER",
          severity: "high",
          message: `Missing mandatory region_id partition filter for role '${roleName}' (expected region_id = '${allowedRegions[0] || "UNKNOWN"}')`
        });
      }
    }

    if (rolePolicy.recordScope.requireOwnerFilter) {
      const hasValidOwnerEq = ownerPredicates.some(
        (p) => p.op === "=" && p.value === subject.userId
      );
      if (!hasValidOwnerEq) {
        violations.push({
          code: "MISSING_MANDATORY_OWNER_FILTER",
          severity: "high",
          message: `Missing mandatory owner_id partition filter for role '${roleName}' (expected owner_id = '${subject.userId || "UNKNOWN"}')`
        });
      }
    }
  }

  return {
    allowed: violations.length === 0,
    violations,
    parsedMetadata: {
      tables: uniqueTables,
      tableRefs,
      columns: Array.from(referencedColumns),
      hasWhere,
      regionPredicates,
      ownerPredicates
    }
  };
}

export function rewriteScopedQuery({ sql, subject, maxRows = 1000 }) {
  const safeMaxRows = Math.min(Math.max(1, Number(maxRows) || 1000), 5000);
  const roleName = subject?.role;
  const rolePolicy = roleName ? WAREHOUSE_SCHEMA.roles[roleName] : null;
  if (!rolePolicy) {
    return {
      rewritten: false,
      error: `Role '${roleName || ""}' is not registered in 5-layer RBAC policy`,
      violations: [{ code: "UNKNOWN_ROLE", severity: "critical", message: "Unknown role" }]
    };
  }

  // Validate structural safety first (never rewrite DDL/DML, UNION, SELECT *, tautologies, forbidden columns, or cross-region tampering).
  const check = validateSqlQuery({ sql, subject, requireExplicitScope: false });
  if (!check.allowed) {
    return {
      rewritten: false,
      error: "Query failed pre-rewrite structural security validation",
      violations: check.violations
    };
  }

  const allowedRegions = resolveAllowedRegions(rolePolicy, subject);
  if (rolePolicy.recordScope.requireRegionFilter && allowedRegions.length === 0) {
    return {
      rewritten: false,
      error: `Scoped role '${roleName}' requires a valid regionId binding`,
      violations: [{ code: "MISSING_SUBJECT_REGION", severity: "critical", message: "Missing subject region binding" }]
    };
  }
  for (const r of allowedRegions) {
    if (!SAFE_SCOPE_VALUE_RE.test(r)) {
      return {
        rewritten: false,
        error: `Unsafe region scope identifier '${r}' rejected`,
        violations: [{ code: "INVALID_SCOPE_LITERAL", severity: "critical", message: "Unsafe region identifier" }]
      };
    }
  }
  if (rolePolicy.recordScope.requireOwnerFilter) {
    if (!subject.userId || !SAFE_SCOPE_VALUE_RE.test(subject.userId)) {
      return {
        rewritten: false,
        error: `Scoped role '${roleName}' requires a valid safe userId binding`,
        violations: [{ code: "MISSING_SUBJECT_OWNER", severity: "critical", message: "Invalid subject userId" }]
      };
    }
  }

  // Build replacements from right to left so string offsets remain exact.
  let rewrittenSql = sql.trim().replace(/;+\s*$/, "");
  const refsDesc = [...check.parsedMetadata.tableRefs].sort((a, b) => b.start - a.start);
  const appliedScopePredicates = {};
  const allowedColumnsByTable = {};

  for (const ref of refsDesc) {
    const allowedCols = rolePolicy.objectGrants[ref.tableName];
    const tableMeta = WAREHOUSE_SCHEMA.tables[ref.tableName];
    allowedColumnsByTable[ref.tableName] = allowedCols;

    const predicates = [];
    if (rolePolicy.recordScope.requireRegionFilter && tableMeta.columns.region_id) {
      if (allowedRegions.length === 1) {
        predicates.push(`region_id = '${allowedRegions[0]}'`);
      } else {
        predicates.push(`region_id IN (${allowedRegions.map((r) => `'${r}'`).join(", ")})`);
      }
    }
    if (rolePolicy.recordScope.requireOwnerFilter && tableMeta.columns.owner_id) {
      predicates.push(`owner_id = '${subject.userId}'`);
    }

    appliedScopePredicates[ref.tableName] = predicates;
    const whereClause = predicates.length > 0 ? ` WHERE ${predicates.join(" AND ")}` : "";
    const viewAlias = ref.alias || ref.tableName;
    const scopedSubquery = `(SELECT ${allowedCols.join(", ")} FROM ${ref.tableName}${whereClause}) AS ${viewAlias}`;

    rewrittenSql =
      rewrittenSql.slice(0, ref.start) + scopedSubquery + rewrittenSql.slice(ref.end);
  }

  // Enforce deterministic LIMIT cap.
  const limitRe = /\bLIMIT\s+(\d+)\b/i;
  const limitMatch = limitRe.exec(rewrittenSql);
  let effectiveLimit = safeMaxRows;
  if (limitMatch) {
    const requested = Number(limitMatch[1]);
    if (requested > safeMaxRows) {
      rewrittenSql = rewrittenSql.replace(limitRe, `LIMIT ${safeMaxRows}`);
      effectiveLimit = safeMaxRows;
    } else {
      effectiveLimit = requested;
    }
  } else {
    rewrittenSql = `${rewrittenSql} LIMIT ${safeMaxRows}`;
  }

  return {
    rewritten: true,
    originalQueryValidated: true,
    role: roleName,
    rewrittenSql,
    scopedTables: check.parsedMetadata.tables,
    allowedColumnsByTable,
    appliedScopePredicates,
    rowLimit: effectiveLimit
  };
}

export function simulateArchiveAccess({
  archiveId,
  role,
  actorId,
  regionId = undefined,
  customerId = undefined
}) {
  const archive = BUSINESS_ARCHIVES[archiveId];
  if (!archive) {
    return {
      archiveId,
      role,
      actorId,
      decision: "DENY",
      reason: `Archive '${archiveId}' not found (available sample archives: ${Object.keys(BUSINESS_ARCHIVES).join(", ")})`,
      visibleSections: {},
      deniedSections: ["all"]
    };
  }

  const allSectionNames = Object.keys(archive.sections);
  const visibleSections = {};
  const fieldRedactions = [];

  if (role === "customer") {
    const effectiveCustomerId = customerId || actorId;
    if (effectiveCustomerId !== archive.customerId) {
      return {
        archiveId,
        role,
        actorId,
        decision: "DENY",
        reason: `Record-level ownership mismatch: customer '${effectiveCustomerId}' cannot view archive owned by another customer`,
        visibleSections: {},
        deniedSections: allSectionNames,
        fieldRedactions: []
      };
    }
    visibleSections.order_summary = archive.sections.order_summary;
    visibleSections.installation_and_service_logs = {
      acceptanceChecklistPassed: archive.sections.installation_and_service_logs.acceptanceChecklistPassed,
      warrantyExpiresAt: archive.sections.installation_and_service_logs.warrantyExpiresAt,
      publicLogs: archive.sections.installation_and_service_logs.publicLogs
    };
    fieldRedactions.push("installation_and_service_logs.diagnosticLogs (internal technician notes hidden)");
    fieldRedactions.push("design_blueprints_and_bom (internal factory BOM hidden)");
    fieldRedactions.push("commercial_pricing_and_margin (dealer rebate and factory margin hidden)");
  } else if (role === "frontline_advisor") {
    if (regionId && String(regionId).toUpperCase() !== archive.regionId) {
      return {
        archiveId,
        role,
        actorId,
        decision: "DENY",
        reason: `Region boundary mismatch: advisor in '${regionId}' cannot access '${archive.regionId}' archive`,
        visibleSections: {},
        deniedSections: allSectionNames,
        fieldRedactions: []
      };
    }
    visibleSections.order_summary = archive.sections.order_summary;
    visibleSections.customer_contact_card = {
      contactName: archive.sections.customer_contact_card.contactName,
      phone: archive.sections.customer_contact_card.maskedPhone,
      address: archive.sections.customer_contact_card.maskedAddress
    };
    visibleSections.commercial_pricing_and_margin = {
      listQuoteCny: archive.sections.commercial_pricing_and_margin.listQuoteCny,
      contractPriceCny: archive.sections.commercial_pricing_and_margin.contractPriceCny
    };
    fieldRedactions.push("customer_contact_card.phone -> masked");
    fieldRedactions.push("customer_contact_card.fullAddress -> district-only masked");
    fieldRedactions.push("commercial_pricing_and_margin.dealerRebatePct & factoryGrossMarginPct -> stripped");
  } else if (role === "designer") {
    if (regionId && String(regionId).toUpperCase() !== archive.regionId) {
      return {
        archiveId,
        role,
        actorId,
        decision: "DENY",
        reason: `Region boundary mismatch: designer in '${regionId}' cannot access '${archive.regionId}' archive`,
        visibleSections: {},
        deniedSections: allSectionNames,
        fieldRedactions: []
      };
    }
    visibleSections.order_summary = archive.sections.order_summary;
    visibleSections.design_blueprints_and_bom = {
      blueprintVersion: archive.sections.design_blueprints_and_bom.blueprintVersion,
      dimensionsSummary: archive.sections.design_blueprints_and_bom.dimensionsSummary,
      materials: archive.sections.design_blueprints_and_bom.materials,
      serviceableParts: archive.sections.design_blueprints_and_bom.serviceableParts
    };
    fieldRedactions.push("design_blueprints_and_bom.factoryBomCostCny -> stripped");
    fieldRedactions.push("customer_contact_card -> denied");
    fieldRedactions.push("commercial_pricing_and_margin -> denied");
  } else if (role === "after_sales_engineer") {
    if (regionId && String(regionId).toUpperCase() !== archive.regionId) {
      return {
        archiveId,
        role,
        actorId,
        decision: "DENY",
        reason: `Region boundary mismatch: engineer in '${regionId}' cannot access '${archive.regionId}' archive`,
        visibleSections: {},
        deniedSections: allSectionNames,
        fieldRedactions: []
      };
    }
    visibleSections.order_summary = archive.sections.order_summary;
    visibleSections.design_blueprints_and_bom = {
      blueprintVersion: archive.sections.design_blueprints_and_bom.blueprintVersion,
      serviceableParts: archive.sections.design_blueprints_and_bom.serviceableParts
    };
    visibleSections.installation_and_service_logs = archive.sections.installation_and_service_logs;
    fieldRedactions.push("design_blueprints_and_bom.factoryBomCostCny -> stripped");
    fieldRedactions.push("commercial_pricing_and_margin -> denied");
    fieldRedactions.push("internal_compliance_audit -> denied");
  } else {
    return {
      archiveId,
      role,
      actorId,
      decision: "DENY",
      reason: `Unsupported archive role '${role}' denied by default-deny policy`,
      visibleSections: {},
      deniedSections: allSectionNames,
      fieldRedactions: []
    };
  }

  const visibleNames = new Set(Object.keys(visibleSections));
  const deniedSections = allSectionNames.filter((s) => !visibleNames.has(s));

  return {
    archiveId: archive.archiveId,
    industryExample: archive.industryExample,
    regionId: archive.regionId,
    role,
    actorId,
    decision: "ALLOW_SCOPED",
    visibleSections,
    deniedSections,
    fieldRedactions,
    fiveLayerSummary: {
      org: archive.orgId,
      object: "structured_business_archive",
      fieldScope: `${visibleNames.size}/${allSectionNames.length} sections visible with field-level redaction`,
      recordScope: role === "customer" ? `customerId=${archive.customerId}` : `regionId=${archive.regionId}`,
      action: "read"
    }
  };
}
