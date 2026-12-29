/**
 * NexusClaw 3D Structured Enterprise Archive Engine (Zero External Dependencies).
 *
 * Solves multi-role context loss across long-cycle enterprise workflows by indexing
 * interactions and versioned artifacts along:
 *   Organization (orgId) x Store/Region (storeOrRegionId) x Customer (customerId)
 * with immutable SHA-256 content hashes, pre-storage PII sanitization, strict
 * role/store isolation, completeness auditing, and redacted handover export.
 */

import crypto from "node:crypto";

export const ACTOR_ROLES = Object.freeze([
  "frontline_advisor",
  "designer",
  "after_sales_engineer",
  "regional_manager"
]);

export const LIFECYCLE_STAGES = Object.freeze([
  "consultation",
  "floorplan_rec",
  "vr_design",
  "remote_video_triage",
  "onsite_repair"
]);

export const ARTIFACT_TYPES = Object.freeze([
  "floorplan_recommendation",
  "vr_rendering_revision",
  "remote_video_triage_snapshot",
  "spare_part_bom",
  "measurement_sheet"
]);

export const COMPLETENESS_GATES = Object.freeze([
  "onsite_dispatch",
  "design_handover",
  "management_review"
]);

const REGION_TO_STORES = Object.freeze({
  "CN-EAST": ["CN-EAST", "ST-SH-01", "ST-HZ-02", "ST-NJ-06"],
  "CN-SOUTH": ["CN-SOUTH", "ST-SZ-03", "ST-GZ-04"],
  "CN-NORTH": ["CN-NORTH", "ST-BJ-04"],
  "CN-WEST": ["CN-WEST", "ST-CD-05"],
  "EU-DACH": ["EU-DACH", "ST-MUC-01", "ST-ZRH-02"]
});

const ROLE_STAGE_VISIBILITY = Object.freeze({
  frontline_advisor: new Set(["consultation", "floorplan_rec"]),
  designer: new Set(["consultation", "floorplan_rec", "vr_design"]),
  after_sales_engineer: new Set([
    "consultation",
    "floorplan_rec",
    "vr_design",
    "remote_video_triage",
    "onsite_repair"
  ]),
  regional_manager: new Set([
    "consultation",
    "floorplan_rec",
    "vr_design",
    "remote_video_triage",
    "onsite_repair"
  ])
});

const ROLE_ARTIFACT_VISIBILITY = Object.freeze({
  frontline_advisor: new Set(["floorplan_recommendation", "measurement_sheet"]),
  designer: new Set(["floorplan_recommendation", "vr_rendering_revision", "measurement_sheet"]),
  after_sales_engineer: new Set([
    "floorplan_recommendation",
    "vr_rendering_revision",
    "remote_video_triage_snapshot",
    "spare_part_bom",
    "measurement_sheet"
  ]),
  regional_manager: new Set([
    "floorplan_recommendation",
    "vr_rendering_revision",
    "remote_video_triage_snapshot",
    "spare_part_bom",
    "measurement_sheet"
  ])
});

const GENESIS_HASH = "0".repeat(64);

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

/**
 * Deterministic pre-archive PII sanitizer.
 * Redacts raw emails, 18-digit CN national IDs, CN mobile numbers, and 16-19 digit bank cards
 * while preserving enterprise technical identifiers (BOM-*, SKU-*, ORD-*, 13-digit timestamps).
 */
export function sanitizeArchiveText(text) {
  if (typeof text !== "string") {
    return { sanitized: "", redactions: [] };
  }
  let out = text;
  const redactions = [];

  const rules = [
    {
      type: "EMAIL",
      regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
      placeholder: "[REDACTED_EMAIL]"
    },
    {
      type: "CN_ID",
      regex: /(?<![A-Za-z0-9_-])[1-8]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?![A-Za-z0-9_-])/g,
      placeholder: "[REDACTED_CN_ID]"
    },
    {
      type: "BANK_CARD",
      regex: /(?<![A-Za-z0-9_-])(?:62|45|52|54)\d{14,17}(?![A-Za-z0-9_-])/g,
      placeholder: "[REDACTED_BANK_CARD]"
    },
    {
      type: "CN_PHONE",
      regex: /(?<![A-Za-z0-9_-])1[3-9]\d{9}(?![A-Za-z0-9_-])/g,
      placeholder: "[REDACTED_PHONE]"
    }
  ];

  for (const rule of rules) {
    out = out.replace(rule.regex, (match) => {
      redactions.push({ type: rule.type, length: match.length });
      return rule.placeholder;
    });
  }

  return { sanitized: out, redactions };
}

function sanitizeRecursive(value, redactionsOut) {
  if (typeof value === "string") {
    const res = sanitizeArchiveText(value);
    redactionsOut.push(...res.redactions);
    return res.sanitized;
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeRecursive(item, redactionsOut));
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = sanitizeRecursive(v, redactionsOut);
    }
    return out;
  }
  return value;
}

function dossierKey(orgId, customerId) {
  return `${orgId}::${customerId}`;
}

function isRegionParentOf(regionId, storeOrRegionId) {
  const children = REGION_TO_STORES[regionId];
  return Array.isArray(children) && children.includes(storeOrRegionId);
}

export class StructuredArchiveEngine {
  constructor({ clock = () => new Date().toISOString(), seedDefaults = true } = {}) {
    this.clock = clock;
    this.dossiers = new Map();
    this.eventCounter = 0;
    this.artifactCounter = 0;

    if (seedDefaults) {
      this._seedEnterpriseDefaults();
    }
  }

  _seedEnterpriseDefaults() {
    // Dossier 1: Leading custom furniture enterprise - complete handover lifecycle in ST-SH-01
    this.archiveInteraction({
      orgId: "ORG-FURN-01",
      storeOrRegionId: "ST-SH-01",
      customerId: "CUST-CF-2026-001",
      actorId: "adv_sh_01",
      actorRole: "frontline_advisor",
      stage: "consultation",
      summary: "Whole-home cabinet consultation for 128 sqm 3-bedroom residence; customer prefers matte walnut and soft-close hardware.",
      structuredFields: {
        residenceAreaSqm: 128,
        roomCount: 3,
        preferredFinish: "matte_walnut",
        targetInstallWindow: "2027-01"
      },
      attachments: [
        {
          filename: "site_measurement_initial.pdf",
          mimeType: "application/pdf",
          sizeBytes: 421880,
          checksumSha256: sha256Hex("site_measurement_initial_v1")
        }
      ],
      restrictedCommercialNotes: "Regional bundle margin 31.4%; standard Q4 tier pricing applied."
    });

    const cfFloorplanEvt = this.archiveInteraction({
      orgId: "ORG-FURN-01",
      storeOrRegionId: "ST-SH-01",
      customerId: "CUST-CF-2026-001",
      actorId: "adv_sh_01",
      actorRole: "frontline_advisor",
      stage: "floorplan_rec",
      summary: "Generated L-shaped kitchen and walk-in wardrobe layout option B based on structural load-bearing wall constraints.",
      designOrderId: "ORD-DES-SH-901",
      assignedDesignerId: "des_sh_07",
      structuredFields: {
        layoutOption: "Option-B-LShape",
        loadBearingWallCleared: true
      }
    });

    this.linkDesignOrTicketArtifact({
      orgId: "ORG-FURN-01",
      storeOrRegionId: "ST-SH-01",
      customerId: "CUST-CF-2026-001",
      actorId: "adv_sh_01",
      actorRole: "frontline_advisor",
      artifactType: "floorplan_recommendation",
      title: "3BR Matte Walnut Layout Recommendation",
      revision: "r1",
      uri: "archive-blob://org-furn-01/st-sh-01/cust-cf-2026-001/floorplan-r1.json",
      designOrderId: "ORD-DES-SH-901",
      assignedDesignerId: "des_sh_07",
      linkedInteractionVersion: cfFloorplanEvt.version,
      metadata: { roomsCovered: ["kitchen", "master_wardrobe", "entryway"], skuCount: 14 }
    });

    const cfVrEvt = this.archiveInteraction({
      orgId: "ORG-FURN-01",
      storeOrRegionId: "ST-SH-01",
      customerId: "CUST-CF-2026-001",
      actorId: "des_sh_07",
      actorRole: "designer",
      stage: "vr_design",
      summary: "Completed VR rendering revision r2 with 18mm moisture-resistant panel BOM and concealed LED track details.",
      designOrderId: "ORD-DES-SH-901",
      assignedDesignerId: "des_sh_07",
      structuredFields: {
        panelThicknessMm: 18,
        lightingVoltage: "24V-DC",
        customerSignoffStatus: "SIGNED"
      }
    });

    this.linkDesignOrTicketArtifact({
      orgId: "ORG-FURN-01",
      storeOrRegionId: "ST-SH-01",
      customerId: "CUST-CF-2026-001",
      actorId: "des_sh_07",
      actorRole: "designer",
      artifactType: "vr_rendering_revision",
      title: "VR Walkthrough Revision 2 (Signed)",
      revision: "r2",
      uri: "archive-blob://org-furn-01/st-sh-01/cust-cf-2026-001/vr-r2.glb",
      designOrderId: "ORD-DES-SH-901",
      assignedDesignerId: "des_sh_07",
      linkedInteractionVersion: cfVrEvt.version,
      metadata: { renderEngine: "internal-vr-v4", lightingApproved: true }
    });

    const cfTriageEvt = this.archiveInteraction({
      orgId: "ORG-FURN-01",
      storeOrRegionId: "ST-SH-01",
      customerId: "CUST-CF-2026-001",
      actorId: "eng_sh_03",
      actorRole: "after_sales_engineer",
      stage: "remote_video_triage",
      summary: "Conducted 8-minute remote video triage for tall pantry door damper alignment; confirmed replacement hinge kit BOM-HG-110D before dispatch.",
      structuredFields: {
        triageDurationMin: 8,
        suspectedFault: "soft_close_damper_preload",
        dispatchRequired: true
      }
    });

    this.linkDesignOrTicketArtifact({
      orgId: "ORG-FURN-01",
      storeOrRegionId: "ST-SH-01",
      customerId: "CUST-CF-2026-001",
      actorId: "eng_sh_03",
      actorRole: "after_sales_engineer",
      artifactType: "remote_video_triage_snapshot",
      title: "Pantry Hinge Alignment Remote Video Frame",
      revision: "r1",
      uri: "archive-blob://org-furn-01/st-sh-01/cust-cf-2026-001/triage-frame-01.webp",
      linkedInteractionVersion: cfTriageEvt.version,
      metadata: { faultCode: "HG-ALIGN-02", lightingQuality: "clear" }
    });

    this.linkDesignOrTicketArtifact({
      orgId: "ORG-FURN-01",
      storeOrRegionId: "ST-SH-01",
      customerId: "CUST-CF-2026-001",
      actorId: "eng_sh_03",
      actorRole: "after_sales_engineer",
      artifactType: "spare_part_bom",
      title: "Onsite Dispatch Spare Part BOM",
      revision: "r1",
      uri: "archive-blob://org-furn-01/st-sh-01/cust-cf-2026-001/spare-bom-r1.json",
      linkedInteractionVersion: cfTriageEvt.version,
      metadata: { items: [{ sku: "BOM-HG-110D", qty: 4 }, { sku: "BOM-SHIM-2MM", qty: 8 }] }
    });

    // Dossier 2: Separate store ST-HZ-02 (incomplete dossier for isolation & completeness tests)
    this.archiveInteraction({
      orgId: "ORG-FURN-01",
      storeOrRegionId: "ST-HZ-02",
      customerId: "CUST-CF-2026-002",
      actorId: "adv_hz_02",
      actorRole: "frontline_advisor",
      stage: "consultation",
      summary: "Initial showroom inquiry for study bookcase customization; awaiting onsite laser measurement.",
      structuredFields: { roomType: "study", laserMeasured: false }
    });

    // Dossier 3: Medical device manufacturer - remote video triage + spare part BOM in CN-SOUTH
    this.archiveInteraction({
      orgId: "ORG-MED-01",
      storeOrRegionId: "CN-SOUTH",
      customerId: "CUST-MD-2026-009",
      actorId: "adv_south_01",
      actorRole: "frontline_advisor",
      stage: "consultation",
      summary: "Hospital lab reported intermittent optical calibration drift on diagnostic console SN-9901-442108.",
      structuredFields: { deviceModel: "DX-OPT-400", serialNumber: "SN-9901-442108", warrantyActive: true }
    });

    const mdTriageEvt = this.archiveInteraction({
      orgId: "ORG-MED-01",
      storeOrRegionId: "CN-SOUTH",
      customerId: "CUST-MD-2026-009",
      actorId: "eng_south_05",
      actorRole: "after_sales_engineer",
      stage: "remote_video_triage",
      summary: "Remote video session verified error code E-407 on reference photodiode module; prepared calibration kit before onsite visit.",
      structuredFields: { errorCode: "E-407", remoteResolutionAttempted: true, onsiteRequired: true }
    });

    this.linkDesignOrTicketArtifact({
      orgId: "ORG-MED-01",
      storeOrRegionId: "CN-SOUTH",
      customerId: "CUST-MD-2026-009",
      actorId: "eng_south_05",
      actorRole: "after_sales_engineer",
      artifactType: "remote_video_triage_snapshot",
      title: "Console Error E-407 Telemetry Snapshot",
      revision: "r1",
      uri: "archive-blob://org-med-01/cn-south/cust-md-2026-009/e407-snapshot.png",
      linkedInteractionVersion: mdTriageEvt.version,
      metadata: { errorCode: "E-407", firmware: "v3.8.22" }
    });

    this.linkDesignOrTicketArtifact({
      orgId: "ORG-MED-01",
      storeOrRegionId: "CN-SOUTH",
      customerId: "CUST-MD-2026-009",
      actorId: "eng_south_05",
      actorRole: "after_sales_engineer",
      artifactType: "spare_part_bom",
      title: "Photodiode Module & Calibration Target BOM",
      revision: "r1",
      uri: "archive-blob://org-med-01/cn-south/cust-md-2026-009/spare-bom-r1.json",
      linkedInteractionVersion: mdTriageEvt.version,
      metadata: { items: [{ sku: "MED-PD-407A", qty: 1 }, { sku: "MED-CAL-REF02", qty: 1 }] }
    });
  }

  _getOrCreateDossier(orgId, storeOrRegionId, customerId) {
    const key = dossierKey(orgId, customerId);
    let dossier = this.dossiers.get(key);
    if (!dossier) {
      dossier = {
        orgId,
        storeOrRegionId,
        customerId,
        createdAt: this.clock(),
        updatedAt: this.clock(),
        headHash: GENESIS_HASH,
        nextVersion: 1,
        events: [],
        artifacts: [],
        designOrders: new Map(), // designOrderId -> assignedDesignerId
        assignedDesigners: new Set()
      };
      this.dossiers.set(key, dossier);
    } else if (dossier.storeOrRegionId !== storeOrRegionId) {
      throw new Error(
        `Store/region mismatch for customer '${customerId}': existing='${dossier.storeOrRegionId}', provided='${storeOrRegionId}'`
      );
    }
    return dossier;
  }

  archiveInteraction({
    orgId,
    storeOrRegionId,
    customerId,
    actorId = "system_actor",
    actorRole,
    stage,
    summary,
    attachments = [],
    structuredFields = {},
    designOrderId = null,
    assignedDesignerId = null,
    restrictedCommercialNotes = null
  }) {
    if (!ACTOR_ROLES.includes(actorRole)) {
      throw new Error(`Invalid actorRole '${actorRole}'. Allowed: ${ACTOR_ROLES.join(", ")}`);
    }
    if (!LIFECYCLE_STAGES.includes(stage)) {
      throw new Error(`Invalid stage '${stage}'. Allowed: ${LIFECYCLE_STAGES.join(", ")}`);
    }
    if (typeof summary !== "string" || summary.trim().length === 0) {
      throw new Error("summary must be a non-empty string");
    }

    const dossier = this._getOrCreateDossier(orgId, storeOrRegionId, customerId);
    const redactions = [];
    const summaryResult = sanitizeArchiveText(summary.trim());
    redactions.push(...summaryResult.redactions);

    const sanitizedFields = sanitizeRecursive(structuredFields || {}, redactions);
    const sanitizedAttachments = (Array.isArray(attachments) ? attachments : []).map((att) => {
      const cleanName = sanitizeArchiveText(String(att.filename || "attachment.bin"));
      redactions.push(...cleanName.redactions);
      return {
        filename: cleanName.sanitized,
        mimeType: String(att.mimeType || "application/octet-stream"),
        sizeBytes: Number.isFinite(att.sizeBytes) ? att.sizeBytes : 0,
        checksumSha256: String(att.checksumSha256 || sha256Hex(`${cleanName.sanitized}:${att.sizeBytes || 0}`))
      };
    });

    let sanitizedCommercial = null;
    if (typeof restrictedCommercialNotes === "string" && restrictedCommercialNotes.trim().length > 0) {
      const commercialRes = sanitizeArchiveText(restrictedCommercialNotes.trim());
      redactions.push(...commercialRes.redactions);
      sanitizedCommercial = commercialRes.sanitized;
    }

    const version = dossier.nextVersion;
    const prevContentHash = dossier.headHash;
    const recordedAt = this.clock();
    this.eventCounter += 1;
    const eventId = `EVT-${String(this.eventCounter).padStart(5, "0")}`;

    const corePayload = {
      recordKind: "interaction",
      eventId,
      version,
      orgId,
      storeOrRegionId,
      customerId,
      actorId,
      actorRole,
      stage,
      summary: summaryResult.sanitized,
      attachments: sanitizedAttachments,
      structuredFields: sanitizedFields,
      designOrderId: designOrderId || null,
      assignedDesignerId: assignedDesignerId || null,
      restrictedCommercialNotes: sanitizedCommercial,
      prevContentHash,
      recordedAt
    };

    const contentHash = sha256Hex(corePayload);
    const immutableRecord = Object.freeze({
      ...corePayload,
      sanitizedRedactionsCount: redactions.length,
      contentHash
    });

    dossier.events.push(immutableRecord);
    dossier.nextVersion += 1;
    dossier.headHash = contentHash;
    dossier.updatedAt = recordedAt;

    if (designOrderId && assignedDesignerId) {
      dossier.designOrders.set(designOrderId, assignedDesignerId);
      dossier.assignedDesigners.add(assignedDesignerId);
    } else if (assignedDesignerId) {
      dossier.assignedDesigners.add(assignedDesignerId);
    }

    return {
      eventId,
      orgId,
      storeOrRegionId,
      customerId,
      version,
      actorRole,
      stage,
      sanitizedSummary: immutableRecord.summary,
      sanitizedRedactionsCount: redactions.length,
      attachmentsCount: sanitizedAttachments.length,
      prevContentHash,
      contentHash,
      recordedAt
    };
  }

  linkDesignOrTicketArtifact({
    orgId,
    storeOrRegionId,
    customerId,
    actorId = "system_actor",
    actorRole,
    artifactType,
    title,
    revision = "r1",
    uri,
    designOrderId = null,
    assignedDesignerId = null,
    linkedInteractionVersion = null,
    metadata = {}
  }) {
    if (!ACTOR_ROLES.includes(actorRole)) {
      throw new Error(`Invalid actorRole '${actorRole}'. Allowed: ${ACTOR_ROLES.join(", ")}`);
    }
    if (!ARTIFACT_TYPES.includes(artifactType)) {
      throw new Error(`Invalid artifactType '${artifactType}'. Allowed: ${ARTIFACT_TYPES.join(", ")}`);
    }

    const dossier = this._getOrCreateDossier(orgId, storeOrRegionId, customerId);
    if (linkedInteractionVersion !== null && linkedInteractionVersion !== undefined) {
      const exists = dossier.events.some((ev) => ev.version === linkedInteractionVersion);
      if (!exists) {
        throw new Error(
          `linkedInteractionVersion ${linkedInteractionVersion} does not exist in customer '${customerId}' timeline`
        );
      }
    }

    const redactions = [];
    const cleanTitle = sanitizeArchiveText(String(title || artifactType));
    redactions.push(...cleanTitle.redactions);
    const cleanMetadata = sanitizeRecursive(metadata || {}, redactions);

    const timelineVersion = dossier.nextVersion;
    const prevContentHash = dossier.headHash;
    const recordedAt = this.clock();
    this.artifactCounter += 1;
    const artifactId = `ART-${String(this.artifactCounter).padStart(5, "0")}`;

    const coreArtifact = {
      recordKind: "artifact",
      artifactId,
      timelineVersion,
      orgId,
      storeOrRegionId,
      customerId,
      actorId,
      actorRole,
      artifactType,
      title: cleanTitle.sanitized,
      revision: String(revision),
      uri: String(uri),
      designOrderId: designOrderId || null,
      assignedDesignerId: assignedDesignerId || null,
      linkedInteractionVersion: linkedInteractionVersion ?? null,
      metadata: cleanMetadata,
      prevContentHash,
      recordedAt
    };

    const artifactHash = sha256Hex(coreArtifact);
    const immutableArtifact = Object.freeze({
      ...coreArtifact,
      sanitizedRedactionsCount: redactions.length,
      artifactHash
    });

    dossier.artifacts.push(immutableArtifact);
    dossier.nextVersion += 1;
    dossier.headHash = artifactHash;
    dossier.updatedAt = recordedAt;

    if (designOrderId && assignedDesignerId) {
      dossier.designOrders.set(designOrderId, assignedDesignerId);
      dossier.assignedDesigners.add(assignedDesignerId);
    } else if (assignedDesignerId) {
      dossier.assignedDesigners.add(assignedDesignerId);
    }

    return {
      artifactId,
      orgId,
      storeOrRegionId,
      customerId,
      artifactType,
      title: immutableArtifact.title,
      revision: immutableArtifact.revision,
      linkedInteractionVersion: immutableArtifact.linkedInteractionVersion,
      timelineVersion,
      prevContentHash,
      artifactHash,
      sanitizedRedactionsCount: redactions.length,
      recordedAt
    };
  }

  _verifyTimelineHashChain(dossier) {
    const timeline = [
      ...dossier.events.map((ev) => ({
        version: ev.version,
        prevContentHash: ev.prevContentHash,
        hash: ev.contentHash,
        payload: {
          recordKind: ev.recordKind,
          eventId: ev.eventId,
          version: ev.version,
          orgId: ev.orgId,
          storeOrRegionId: ev.storeOrRegionId,
          customerId: ev.customerId,
          actorId: ev.actorId,
          actorRole: ev.actorRole,
          stage: ev.stage,
          summary: ev.summary,
          attachments: ev.attachments,
          structuredFields: ev.structuredFields,
          designOrderId: ev.designOrderId,
          assignedDesignerId: ev.assignedDesignerId,
          restrictedCommercialNotes: ev.restrictedCommercialNotes,
          prevContentHash: ev.prevContentHash,
          recordedAt: ev.recordedAt
        }
      })),
      ...dossier.artifacts.map((art) => ({
        version: art.timelineVersion,
        prevContentHash: art.prevContentHash,
        hash: art.artifactHash,
        payload: {
          recordKind: art.recordKind,
          artifactId: art.artifactId,
          timelineVersion: art.timelineVersion,
          orgId: art.orgId,
          storeOrRegionId: art.storeOrRegionId,
          customerId: art.customerId,
          actorId: art.actorId,
          actorRole: art.actorRole,
          artifactType: art.artifactType,
          title: art.title,
          revision: art.revision,
          uri: art.uri,
          designOrderId: art.designOrderId,
          assignedDesignerId: art.assignedDesignerId,
          linkedInteractionVersion: art.linkedInteractionVersion,
          metadata: art.metadata,
          prevContentHash: art.prevContentHash,
          recordedAt: art.recordedAt
        }
      }))
    ].sort((a, b) => a.version - b.version);

    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < timeline.length; i += 1) {
      const entry = timeline[i];
      if (entry.version !== i + 1) {
        return { valid: false, checkedVersions: i, headHash: expectedPrev, error: `Version gap at index ${i}` };
      }
      if (entry.prevContentHash !== expectedPrev) {
        return { valid: false, checkedVersions: i, headHash: expectedPrev, error: `Broken prevHash at version ${entry.version}` };
      }
      const recomputed = sha256Hex(entry.payload);
      if (recomputed !== entry.hash) {
        return { valid: false, checkedVersions: i, headHash: expectedPrev, error: `Hash mismatch at version ${entry.version}` };
      }
      expectedPrev = entry.hash;
    }

    return {
      valid: expectedPrev === dossier.headHash,
      checkedVersions: timeline.length,
      headHash: expectedPrev
    };
  }

  _authorizeDossierAccess({
    orgId,
    requesterStoreOrRegionId,
    requesterId,
    requesterRole,
    customerId,
    assignedDesignOrderIds = [],
    authorizedCustomerIds = []
  }) {
    if (!ACTOR_ROLES.includes(requesterRole)) {
      return {
        allowed: false,
        code: "ACCESS_DENIED",
        reason: "UNKNOWN_ACTOR_ROLE",
        detail: `Role '${requesterRole}' is not recognized.`
      };
    }

    // Check if customer exists in another org (explicit tenant isolation)
    const key = dossierKey(orgId, customerId);
    const dossier = this.dossiers.get(key);
    if (!dossier) {
      const existsInOtherOrg = Array.from(this.dossiers.values()).some((d) => d.customerId === customerId);
      if (existsInOtherOrg) {
        return {
          allowed: false,
          code: "ACCESS_DENIED",
          reason: "CROSS_ORG_ACCESS_BLOCKED",
          detail: `Tenant '${orgId}' is not authorized to query customer '${customerId}'.`
        };
      }
      return {
        allowed: false,
        code: "NOT_FOUND",
        reason: "DOSSIER_NOT_FOUND",
        detail: `No archive dossier found for orgId='${orgId}', customerId='${customerId}'.`
      };
    }

    const samePartition = requesterStoreOrRegionId === dossier.storeOrRegionId;

    if (requesterRole === "frontline_advisor") {
      if (!samePartition) {
        return {
          allowed: false,
          code: "ACCESS_DENIED",
          reason: "CROSS_STORE_ACCESS_BLOCKED",
          detail: `frontline_advisor in '${requesterStoreOrRegionId}' cannot read archive belonging to '${dossier.storeOrRegionId}'.`
        };
      }
      return { allowed: true, dossier };
    }

    if (requesterRole === "designer") {
      if (!samePartition) {
        return {
          allowed: false,
          code: "ACCESS_DENIED",
          reason: "CROSS_STORE_ACCESS_BLOCKED",
          detail: `designer in '${requesterStoreOrRegionId}' cannot access design orders in '${dossier.storeOrRegionId}'.`
        };
      }
      const orderList = Array.isArray(assignedDesignOrderIds) ? assignedDesignOrderIds : [];
      const matchesByDesignerId = dossier.assignedDesigners.has(requesterId);
      const matchesByOrderId = orderList.some((oid) => dossier.designOrders.has(oid));
      if (!matchesByDesignerId && !matchesByOrderId) {
        return {
          allowed: false,
          code: "ACCESS_DENIED",
          reason: "UNASSIGNED_DESIGN_ORDER",
          detail: `designer '${requesterId}' is not assigned to any design order in customer '${customerId}' dossier.`
        };
      }
      return { allowed: true, dossier };
    }

    if (requesterRole === "after_sales_engineer") {
      const explicitAuth = Array.isArray(authorizedCustomerIds) && authorizedCustomerIds.includes(customerId);
      if (!samePartition && !explicitAuth) {
        return {
          allowed: false,
          code: "ACCESS_DENIED",
          reason: "CROSS_STORE_OR_UNAUTHORIZED_CUSTOMER",
          detail: `after_sales_engineer '${requesterId}' in '${requesterStoreOrRegionId}' lacks store match or explicit authorization for '${customerId}'.`
        };
      }
      return { allowed: true, dossier };
    }

    // regional_manager
    if (!samePartition && !isRegionParentOf(requesterStoreOrRegionId, dossier.storeOrRegionId)) {
      return {
        allowed: false,
        code: "ACCESS_DENIED",
        reason: "CROSS_REGION_ACCESS_BLOCKED",
        detail: `regional_manager in '${requesterStoreOrRegionId}' cannot inspect store/region '${dossier.storeOrRegionId}'.`
      };
    }
    return { allowed: true, dossier };
  }

  queryRoleArchive({
    orgId,
    requesterStoreOrRegionId,
    requesterId,
    requesterRole,
    customerId,
    assignedDesignOrderIds = [],
    authorizedCustomerIds = [],
    stageFilter = null
  }) {
    const auth = this._authorizeDossierAccess({
      orgId,
      requesterStoreOrRegionId,
      requesterId,
      requesterRole,
      customerId,
      assignedDesignOrderIds,
      authorizedCustomerIds
    });

    if (!auth.allowed) {
      return {
        decision: auth.code,
        code: auth.code,
        reason: auth.reason,
        detail: auth.detail,
        orgId,
        requesterStoreOrRegionId,
        requesterId,
        requesterRole,
        customerId,
        events: [],
        artifacts: []
      };
    }

    const { dossier } = auth;
    const allowedStages = ROLE_STAGE_VISIBILITY[requesterRole];
    const allowedArtifacts = ROLE_ARTIFACT_VISIBILITY[requesterRole];
    const includeCommercial = requesterRole === "regional_manager";

    const hiddenStages = new Set();
    const visibleEvents = [];
    for (const ev of dossier.events) {
      if (!allowedStages.has(ev.stage)) {
        hiddenStages.add(ev.stage);
        continue;
      }
      if (stageFilter && ev.stage !== stageFilter) {
        continue;
      }
      const projected = {
        eventId: ev.eventId,
        version: ev.version,
        actorId: ev.actorId,
        actorRole: ev.actorRole,
        stage: ev.stage,
        summary: ev.summary,
        attachments: deepClone(ev.attachments),
        structuredFields: deepClone(ev.structuredFields),
        designOrderId: ev.designOrderId,
        assignedDesignerId: ev.assignedDesignerId,
        contentHash: ev.contentHash,
        recordedAt: ev.recordedAt
      };
      if (includeCommercial && ev.restrictedCommercialNotes) {
        projected.restrictedCommercialNotes = ev.restrictedCommercialNotes;
      }
      visibleEvents.push(projected);
    }

    const hiddenArtifactTypes = new Set();
    const visibleArtifacts = [];
    for (const art of dossier.artifacts) {
      if (!allowedArtifacts.has(art.artifactType)) {
        hiddenArtifactTypes.add(art.artifactType);
        continue;
      }
      visibleArtifacts.push({
        artifactId: art.artifactId,
        timelineVersion: art.timelineVersion,
        actorRole: art.actorRole,
        artifactType: art.artifactType,
        title: art.title,
        revision: art.revision,
        uri: art.uri,
        designOrderId: art.designOrderId,
        linkedInteractionVersion: art.linkedInteractionVersion,
        metadata: deepClone(art.metadata),
        artifactHash: art.artifactHash,
        recordedAt: art.recordedAt
      });
    }

    return {
      decision: "ALLOW_SCOPED",
      code: "OK",
      orgId: dossier.orgId,
      storeOrRegionId: dossier.storeOrRegionId,
      customerId: dossier.customerId,
      requesterRole,
      visibleStages: Array.from(allowedStages),
      hiddenStagesPresent: Array.from(hiddenStages),
      hiddenArtifactTypesPresent: Array.from(hiddenArtifactTypes),
      commercialNotesIncluded: includeCommercial,
      headHash: dossier.headHash,
      events: visibleEvents,
      artifacts: visibleArtifacts
    };
  }

  auditArchiveCompleteness({ orgId, customerId, targetGate = "onsite_dispatch" }) {
    if (!COMPLETENESS_GATES.includes(targetGate)) {
      throw new Error(`Invalid targetGate '${targetGate}'. Allowed: ${COMPLETENESS_GATES.join(", ")}`);
    }

    const dossier = this.dossiers.get(dossierKey(orgId, customerId));
    if (!dossier) {
      return {
        orgId,
        customerId,
        targetGate,
        passed: false,
        completenessScorePct: 0,
        missingRequirements: ["DOSSIER_NOT_FOUND"],
        presentChecks: [],
        chainIntegrity: { valid: false, checkedVersions: 0, headHash: GENESIS_HASH }
      };
    }

    const stagesPresent = new Set(dossier.events.map((e) => e.stage));
    const artifactsPresent = new Set(dossier.artifacts.map((a) => a.artifactType));
    const chainIntegrity = this._verifyTimelineHashChain(dossier);

    const checks = [];
    const addCheck = (id, label, ok) => checks.push({ id, label, ok });

    addCheck("HAS_CONSULTATION", "Initial consultation interaction recorded", stagesPresent.has("consultation"));
    addCheck("HASH_CHAIN_VALID", "Immutable SHA-256 content hash chain intact", chainIntegrity.valid);

    if (targetGate === "onsite_dispatch") {
      addCheck(
        "HAS_DESIGN_OR_TRIAGE_EVENT",
        "Prior VR design or remote video triage note recorded",
        stagesPresent.has("vr_design") || stagesPresent.has("remote_video_triage")
      );
      addCheck(
        "HAS_VISUAL_OR_TRIAGE_ARTIFACT",
        "Linked VR rendering revision or remote video triage snapshot",
        artifactsPresent.has("vr_rendering_revision") || artifactsPresent.has("remote_video_triage_snapshot")
      );
      addCheck("HAS_SPARE_PART_BOM", "Linked spare-part BOM for onsite dispatch", artifactsPresent.has("spare_part_bom"));
    } else if (targetGate === "design_handover") {
      addCheck("HAS_FLOORPLAN_REC", "Floorplan recommendation stage recorded", stagesPresent.has("floorplan_rec"));
      addCheck("HAS_VR_DESIGN", "VR design stage recorded", stagesPresent.has("vr_design"));
      addCheck(
        "HAS_FLOORPLAN_ARTIFACT",
        "Linked floorplan recommendation artifact",
        artifactsPresent.has("floorplan_recommendation")
      );
      addCheck(
        "HAS_VR_ARTIFACT",
        "Linked VR rendering revision artifact",
        artifactsPresent.has("vr_rendering_revision")
      );
    } else {
      // management_review
      addCheck("MULTI_STAGE_COVERAGE", "At least 2 lifecycle stages documented", stagesPresent.size >= 2);
      addCheck("HAS_LINKED_ARTIFACT", "At least 1 versioned artifact linked", dossier.artifacts.length >= 1);
    }

    const passedCount = checks.filter((c) => c.ok).length;
    const missingRequirements = checks.filter((c) => !c.ok).map((c) => c.id);
    const presentChecks = checks.filter((c) => c.ok).map((c) => c.id);
    const completenessScorePct = Math.round((passedCount / checks.length) * 10000) / 100;

    return {
      orgId,
      storeOrRegionId: dossier.storeOrRegionId,
      customerId,
      targetGate,
      passed: missingRequirements.length === 0,
      completenessScorePct,
      missingRequirements,
      presentChecks,
      chainIntegrity
    };
  }

  exportHandoverDossier({
    orgId,
    requesterStoreOrRegionId,
    requesterId,
    requesterRole,
    customerId,
    format = "json",
    assignedDesignOrderIds = [],
    authorizedCustomerIds = [],
    targetGate = "onsite_dispatch"
  }) {
    if (format !== "json" && format !== "markdown") {
      throw new Error(`Invalid format '${format}'. Allowed: json, markdown`);
    }

    const scoped = this.queryRoleArchive({
      orgId,
      requesterStoreOrRegionId,
      requesterId,
      requesterRole,
      customerId,
      assignedDesignOrderIds,
      authorizedCustomerIds
    });

    if (scoped.decision !== "ALLOW_SCOPED") {
      return {
        decision: scoped.decision,
        code: scoped.code,
        reason: scoped.reason,
        detail: scoped.detail,
        format
      };
    }

    const completeness = this.auditArchiveCompleteness({ orgId, customerId, targetGate });

    // Merge chronologically by version / timelineVersion
    const timeline = [
      ...scoped.events.map((ev) => ({
        version: ev.version,
        kind: "interaction",
        stageOrType: ev.stage,
        actorRole: ev.actorRole,
        summary: ev.summary,
        hash: ev.contentHash,
        recordedAt: ev.recordedAt,
        details: {
          eventId: ev.eventId,
          attachments: ev.attachments,
          structuredFields: ev.structuredFields,
          ...(ev.restrictedCommercialNotes ? { restrictedCommercialNotes: ev.restrictedCommercialNotes } : {})
        }
      })),
      ...scoped.artifacts.map((art) => ({
        version: art.timelineVersion,
        kind: "artifact",
        stageOrType: art.artifactType,
        actorRole: art.actorRole,
        summary: `${art.title} (${art.revision})`,
        hash: art.artifactHash,
        recordedAt: art.recordedAt,
        details: {
          artifactId: art.artifactId,
          uri: art.uri,
          linkedInteractionVersion: art.linkedInteractionVersion,
          metadata: art.metadata
        }
      }))
    ].sort((a, b) => a.version - b.version);

    const dossierPayload = {
      exportVersion: "1.0.0",
      exportedAt: this.clock(),
      orgId: scoped.orgId,
      storeOrRegionId: scoped.storeOrRegionId,
      customerId: scoped.customerId,
      authorizedRecipient: {
        requesterId,
        requesterRole,
        requesterStoreOrRegionId
      },
      redactionPolicy: "PRE_STORAGE_PII_SANITIZED_AND_ROLE_SCOPED",
      completenessGate: {
        targetGate,
        passed: completeness.passed,
        completenessScorePct: completeness.completenessScorePct,
        missingRequirements: completeness.missingRequirements
      },
      headHash: scoped.headHash,
      timeline
    };

    const exportChecksumSha256 = sha256Hex(dossierPayload);

    if (format === "markdown") {
      const lines = [
        `# Enterprise Handover Dossier: ${scoped.customerId}`,
        "",
        `- **Org / Partition:** \`${scoped.orgId}\` / \`${scoped.storeOrRegionId}\``,
        `- **Authorized Recipient:** \`${requesterId}\` (\`${requesterRole}\`)`,
        `- **Redaction Policy:** \`${dossierPayload.redactionPolicy}\``,
        `- **Completeness Gate (\`${targetGate}\`):** ${completeness.passed ? "PASS" : "INCOMPLETE"} (${completeness.completenessScorePct}%)`,
        `- **Timeline Head SHA-256:** \`${scoped.headHash}\``,
        `- **Export Checksum SHA-256:** \`${exportChecksumSha256}\``,
        "",
        "## Chronological Handover Timeline",
        ""
      ];
      for (const item of timeline) {
        lines.push(
          `- **v${item.version} [${item.kind}:${item.stageOrType}]** (${item.actorRole}) — ${item.summary} \`sha256:${item.hash.slice(0, 12)}\``
        );
      }
      if (completeness.missingRequirements.length > 0) {
        lines.push("", "## Missing Completeness Requirements", "");
        for (const req of completeness.missingRequirements) {
          lines.push(`- \`${req}\``);
        }
      }
      return {
        decision: "ALLOW_SCOPED",
        code: "OK",
        format: "markdown",
        exportChecksumSha256,
        completenessPassed: completeness.passed,
        markdown: lines.join("\n")
      };
    }

    return {
      decision: "ALLOW_SCOPED",
      code: "OK",
      format: "json",
      exportChecksumSha256,
      dossier: dossierPayload
    };
  }

  get3dEntityModelSchema() {
    return {
      model: "NexusClaw 3D Enterprise Structured Archive",
      version: "1.0.0",
      dimensions: {
        dimension1_tenant: "orgId (strict hard tenant boundary)",
        dimension2_partition: "storeOrRegionId (store/regional isolation with hierarchical regional_manager scope)",
        dimension3_entity: "customerId (immutable chronologically versioned SHA-256 hash chain)"
      },
      actorRoles: ACTOR_ROLES,
      lifecycleStages: LIFECYCLE_STAGES,
      artifactTypes: ARTIFACT_TYPES,
      completenessGates: COMPLETENESS_GATES,
      roleIsolationMatrix: {
        frontline_advisor: {
          partitionScope: "own_store_only",
          visibleStages: Array.from(ROLE_STAGE_VISIBILITY.frontline_advisor),
          visibleArtifacts: Array.from(ROLE_ARTIFACT_VISIBILITY.frontline_advisor),
          commercialNotes: false
        },
        designer: {
          partitionScope: "own_store_and_assigned_design_order",
          visibleStages: Array.from(ROLE_STAGE_VISIBILITY.designer),
          visibleArtifacts: Array.from(ROLE_ARTIFACT_VISIBILITY.designer),
          commercialNotes: false
        },
        after_sales_engineer: {
          partitionScope: "own_store_or_explicitly_authorized_customer",
          visibleStages: Array.from(ROLE_STAGE_VISIBILITY.after_sales_engineer),
          visibleArtifacts: Array.from(ROLE_ARTIFACT_VISIBILITY.after_sales_engineer),
          commercialNotes: false
        },
        regional_manager: {
          partitionScope: "own_region_and_child_stores",
          visibleStages: Array.from(ROLE_STAGE_VISIBILITY.regional_manager),
          visibleArtifacts: Array.from(ROLE_ARTIFACT_VISIBILITY.regional_manager),
          commercialNotes: true
        }
      },
      liveStats: {
        totalDossiers: this.dossiers.size,
        totalInteractions: Array.from(this.dossiers.values()).reduce((acc, d) => acc + d.events.length, 0),
        totalArtifacts: Array.from(this.dossiers.values()).reduce((acc, d) => acc + d.artifacts.length, 0)
      }
    };
  }
}
