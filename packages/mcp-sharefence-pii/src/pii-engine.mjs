import crypto from "node:crypto";

const VALID_CN_PROVINCES = new Set([
  "11", "12", "13", "14", "15",
  "21", "22", "23",
  "31", "32", "33", "34", "35", "36", "37",
  "41", "42", "43", "44", "45", "46",
  "50", "51", "52", "53", "54",
  "61", "62", "63", "64", "65",
  "71", "81", "82", "91"
]);

const GB11643_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const GB11643_CHECK_CHARS = ["1", "0", "X", "9", "8", "7", "6", "5", "4", "3", "2"];

const IBAN_LENGTHS = Object.freeze({
  AD: 24, AE: 23, AT: 20, BE: 16, BG: 22, CH: 21, CY: 28, CZ: 24,
  DE: 22, DK: 18, EE: 20, ES: 24, FI: 18, FR: 27, GB: 22, GR: 27,
  HR: 21, HU: 28, IE: 22, IS: 26, IT: 27, LI: 21, LT: 20, LU: 20,
  LV: 21, MC: 27, MT: 31, NL: 18, NO: 15, PL: 28, PT: 25, RO: 24,
  SE: 24, SI: 19, SK: 24
});

const TECHNICAL_NON_PII_KEYS = new Set([
  "sku", "bom_sku", "bom_code", "bom_id", "part_no", "part_number",
  "order_id", "sales_order_id", "po_number", "invoice_no", "batch_no",
  "batch_id", "lot_no", "serial_no", "serial_number", "trace_id",
  "request_id", "correlation_id", "timestamp", "timestamp_ms", "epoch_ms",
  "created_at_ms", "updated_at_ms", "warehouse_code", "model_code"
]);

const SENSITIVE_FIELD_RULES = [
  {
    type: "FIELD_NAME",
    tokenPrefix: "NAME",
    keys: new Set([
      "name", "full_name", "contact_name", "recipient", "recipient_name",
      "customer_name", "patient_name", "owner_name", "employee_name",
      "legal_representative", "emergency_contact_name", "signer_name"
    ])
  },
  {
    type: "FIELD_ADDRESS",
    tokenPrefix: "ADDRESS",
    keys: new Set([
      "address", "home_address", "delivery_address", "shipping_address",
      "billing_address", "street_address", "residence", "installation_address",
      "site_address"
    ])
  },
  {
    type: "FIELD_DOB",
    tokenPrefix: "DOB",
    keys: new Set(["dob", "date_of_birth", "birth_date", "birthday"])
  },
  {
    type: "FIELD_GOV_ID",
    tokenPrefix: "GOV_ID",
    keys: new Set([
      "passport", "passport_no", "passport_number", "tax_id",
      "medical_record_no", "patient_id", "driver_license"
    ])
  }
];

const QUASI_IDENTIFIER_KEYS = new Set([
  "name", "full_name", "contact_name", "recipient_name", "patient_name",
  "customer_name", "address", "home_address", "delivery_address",
  "installation_address", "dob", "date_of_birth", "phone", "mobile",
  "email", "cn_id", "national_id", "ssn", "bank_card", "iban",
  "postal_code", "diagnosis", "salary", "compensation"
]);

const SKU_OR_ORDER_PREFIX_RE = /\b(?:BOM|SKU|ORD|ORDER|SO|PO|LOT|INV|SN|PART|ITEM|BATCH|TRACE|TS|EPOCH|MODEL|DOC|REF|SKU_ID)[-_:#=\s]{0,3}$/i;

const TOKEN_PREFIX_BY_TYPE = Object.freeze({
  CN_ID: "CN_ID",
  CN_MOBILE: "PHONE",
  CN_LANDLINE: "LANDLINE",
  BANK_CARD: "BANK_CARD",
  EMAIL: "EMAIL",
  US_SSN: "SSN",
  IBAN: "IBAN",
  FIELD_NAME: "NAME",
  FIELD_ADDRESS: "ADDRESS",
  FIELD_DOB: "DOB",
  FIELD_GOV_ID: "GOV_ID"
});

const DETECTOR_PRIORITY = Object.freeze({
  CN_ID: 100,
  IBAN: 95,
  BANK_CARD: 90,
  EMAIL: 85,
  US_SSN: 80,
  CN_LANDLINE: 75,
  CN_MOBILE: 70
});

export const DEFAULT_SHAREFENCE_POLICY = Object.freeze({
  policyVersion: "sharefence-v1.0.0",
  gatewayMode: "pre_model_redaction",
  encryption: {
    algorithm: "aes-256-gcm",
    keyScope: "per_session_vault",
    ivLengthBytes: 12
  },
  enabledDetectors: [
    "CN_ID (GB11643-1999 checksum + calendar date)",
    "CN_MOBILE (context-aware, timestamp/SKU suppressed)",
    "CN_LANDLINE",
    "BANK_CARD (Luhn + network BIN validation)",
    "EMAIL",
    "US_SSN (SSA area/group/serial validation)",
    "IBAN (ISO 13616 length + mod-97 checksum)",
    "COMPOSITE_JSON_PII_FIELDS"
  ],
  falsePositiveSuppression: [
    "BOM/SKU/Order/Part/Batch prefixed numeric codes",
    "13-digit Unix millisecond timestamps (16xxxxxxxxxxx - 19xxxxxxxxxxx)",
    "Non-PII technical JSON keys (sku, bom_code, order_id, epoch_ms, serial_no, trace_id)",
    "Invalid checksum 18-digit identifiers and non-Luhn serial numbers"
  ],
  roleRestorationMatrix: {
    admin_compliance: "full_restore",
    regional_manager: "partial_masked_restore",
    frontline_agent: "redacted_only",
    default: "deny"
  }
});

export function isValidCalendarDate(year, month, day) {
  if (year < 1900 || year > 2099) return false;
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > 31) return false;
  const dt = new Date(Date.UTC(year, month - 1, day));
  return (
    dt.getUTCFullYear() === year &&
    dt.getUTCMonth() === month - 1 &&
    dt.getUTCDate() === day
  );
}

export function validateCnId(raw) {
  if (typeof raw !== "string") return false;
  const normalized = raw.trim().toUpperCase();
  if (!/^[1-9]\d{16}[\dX]$/.test(normalized)) return false;
  if (!VALID_CN_PROVINCES.has(normalized.slice(0, 2))) return false;
  const year = Number(normalized.slice(6, 10));
  const month = Number(normalized.slice(10, 12));
  const day = Number(normalized.slice(12, 14));
  if (!isValidCalendarDate(year, month, day)) return false;
  let sum = 0;
  for (let i = 0; i < 17; i += 1) {
    sum += Number(normalized[i]) * GB11643_WEIGHTS[i];
  }
  const expected = GB11643_CHECK_CHARS[sum % 11];
  return normalized[17] === expected;
}

export function validateLuhn(raw) {
  const digits = String(raw).replace(/[\s-]/g, "");
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;

  // Network BIN prefix sanity check (UnionPay, Visa, Mastercard, Amex, Discover, JCB).
  const validBin =
    /^4\d{12}(\d{3})?(\d{3})?$/.test(digits) ||
    /^(5[1-5]\d{14}|2(22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(digits) ||
    /^3[47]\d{13}$/.test(digits) ||
    /^62\d{14,17}$/.test(digits) ||
    /^(6011\d{12}|65\d{14})$/.test(digits) ||
    /^35(2[89]|[3-8]\d)\d{12}$/.test(digits);

  if (!validBin) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = Number(digits[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

export function validateUsSsn(raw) {
  if (typeof raw !== "string") return false;
  const match = /^(\d{3})-(\d{2})-(\d{4})$/.exec(raw.trim());
  if (!match) return false;
  const area = Number(match[1]);
  const group = Number(match[2]);
  const serial = Number(match[3]);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

export function validateIban(raw) {
  if (typeof raw !== "string") return false;
  const normalized = raw.replace(/[\s-]/g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(normalized)) return false;
  const country = normalized.slice(0, 2);
  const expectedLength = IBAN_LENGTHS[country];
  if (!expectedLength || normalized.length !== expectedLength) return false;

  const rearranged = normalized.slice(4) + normalized.slice(0, 4);
  let numeric = "";
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    if (code >= 65 && code <= 90) {
      numeric += String(code - 55);
    } else {
      numeric += ch;
    }
  }
  return BigInt(numeric) % 97n === 1n;
}

function previewSnippet(value) {
  const str = String(value);
  if (str.length <= 6) return "***";
  return `${str.slice(0, 3)}***${str.slice(-3)}`;
}

function isEpochTimestampCandidate(text, start, end) {
  const expandedStart = Math.max(0, start - 2);
  const expandedEnd = Math.min(text.length, end + 2);
  const windowStr = text.slice(expandedStart, expandedEnd);
  return /\b1[6-9]\d{11}\b/.test(windowStr);
}

function hasSkuOrOrderPrefix(text, start) {
  const lookbehind = text.slice(Math.max(0, start - 24), start);
  return SKU_OR_ORDER_PREFIX_RE.test(lookbehind);
}

function isInsideExistingToken(text, start, end) {
  const before = text.slice(Math.max(0, start - 16), start);
  const after = text.slice(end, Math.min(text.length, end + 8));
  return /\[PII_[A-Z_]+_$/.test(before) && after.startsWith("]");
}

function scanTextSpans(text, { keyName = null, jsonPath = "$" } = {}) {
  const findings = [];
  const suppressed = [];
  const normalizedKey = keyName ? keyName.toLowerCase() : null;

  if (normalizedKey && TECHNICAL_NON_PII_KEYS.has(normalizedKey)) {
    const naiveDigits = text.match(/\d{10,19}/g);
    if (naiveDigits) {
      for (const candidate of naiveDigits) {
        suppressed.push({
          detector: "CONTEXT_GUARD",
          reason: `Suppressed technical non-PII JSON key '${keyName}'`,
          jsonPath,
          rawPreview: previewSnippet(candidate)
        });
      }
    }
    return { findings, suppressed };
  }

  const candidateMatches = [];

  // 1. CN National ID (18 chars)
  const cnIdRe = /(?<![A-Za-z0-9])([1-9]\d{16}[\dXx])(?![A-Za-z0-9])/g;
  for (const m of text.matchAll(cnIdRe)) {
    const value = m[1];
    const start = m.index;
    const end = start + value.length;
    if (hasSkuOrOrderPrefix(text, start)) {
      suppressed.push({
        detector: "CN_ID",
        reason: "Preceded by SKU/BOM/Order identifier prefix",
        jsonPath,
        rawPreview: previewSnippet(value)
      });
      continue;
    }
    if (!validateCnId(value)) {
      suppressed.push({
        detector: "CN_ID",
        reason: "Failed GB11643-1999 province/date/checksum validation",
        jsonPath,
        rawPreview: previewSnippet(value)
      });
      continue;
    }
    candidateMatches.push({
      type: "CN_ID",
      value,
      start,
      end,
      jsonPath,
      confidence: 0.99,
      validation: "gb11643_checksum_verified"
    });
  }

  // 2. IBAN
  const ibanRe = /(?<![A-Za-z0-9])([A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?)(?![A-Za-z0-9])/g;
  for (const m of text.matchAll(ibanRe)) {
    const value = m[1].trim();
    const start = m.index;
    const end = start + value.length;
    if (validateIban(value)) {
      candidateMatches.push({
        type: "IBAN",
        value,
        start,
        end,
        jsonPath,
        confidence: 0.99,
        validation: "iso13616_mod97_verified"
      });
    }
  }

  // 3. Bank Card (13-19 digits, optionally space/hyphen grouped)
  const cardRe = /(?<![A-Za-z0-9])((?:\d[\s-]?){13,19})(?![A-Za-z0-9])/g;
  for (const m of text.matchAll(cardRe)) {
    const value = m[1].trim();
    const digitsOnly = value.replace(/[\s-]/g, "");
    if (digitsOnly.length < 13 || digitsOnly.length > 19) continue;
    const start = m.index;
    const end = start + value.length;
    if (digitsOnly.length === 13 && /^1[6-9]\d{11}$/.test(digitsOnly)) {
      suppressed.push({
        detector: "BANK_CARD",
        reason: "Suppressed 13-digit Unix millisecond timestamp",
        jsonPath,
        rawPreview: previewSnippet(value)
      });
      continue;
    }
    if (hasSkuOrOrderPrefix(text, start)) {
      suppressed.push({
        detector: "BANK_CARD",
        reason: "Preceded by SKU/BOM/Order identifier prefix",
        jsonPath,
        rawPreview: previewSnippet(value)
      });
      continue;
    }
    if (!validateLuhn(value)) {
      if (digitsOnly.length >= 15 && digitsOnly.length <= 19) {
        suppressed.push({
          detector: "BANK_CARD",
          reason: "Failed Luhn or card network BIN validation",
          jsonPath,
          rawPreview: previewSnippet(value),
          _start: start,
          _end: end
        });
      }
      continue;
    }
    candidateMatches.push({
      type: "BANK_CARD",
      value,
      start,
      end,
      jsonPath,
      confidence: 0.98,
      validation: "luhn_and_bin_verified"
    });
  }

  // 4. Email
  const emailRe = /(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])/g;
  for (const m of text.matchAll(emailRe)) {
    const value = m[1];
    const start = m.index;
    const end = start + value.length;
    candidateMatches.push({
      type: "EMAIL",
      value,
      start,
      end,
      jsonPath,
      confidence: 0.97,
      validation: "rfc_email_pattern"
    });
  }

  // 5. US SSN
  const ssnRe = /(?<![A-Za-z0-9-])(\d{3}-\d{2}-\d{4})(?![A-Za-z0-9-])/g;
  for (const m of text.matchAll(ssnRe)) {
    const value = m[1];
    const start = m.index;
    const end = start + value.length;
    if (hasSkuOrOrderPrefix(text, start)) {
      suppressed.push({
        detector: "US_SSN",
        reason: "Preceded by SKU/BOM/Order identifier prefix",
        jsonPath,
        rawPreview: previewSnippet(value)
      });
      continue;
    }
    if (!validateUsSsn(value)) {
      suppressed.push({
        detector: "US_SSN",
        reason: "Invalid SSA area/group/serial segment",
        jsonPath,
        rawPreview: previewSnippet(value)
      });
      continue;
    }
    candidateMatches.push({
      type: "US_SSN",
      value,
      start,
      end,
      jsonPath,
      confidence: 0.97,
      validation: "ssa_range_verified"
    });
  }

  // 6. CN Landline
  const landlineRe = /(?<![A-Za-z0-9_-])((?:0\d{2,3}-|\(0\d{2,3}\)\s?)\d{7,8})(?![A-Za-z0-9])/g;
  for (const m of text.matchAll(landlineRe)) {
    const value = m[1];
    const start = m.index;
    const end = start + value.length;
    if (hasSkuOrOrderPrefix(text, start)) {
      suppressed.push({
        detector: "CN_LANDLINE",
        reason: "Preceded by SKU/BOM/Order identifier prefix",
        jsonPath,
        rawPreview: previewSnippet(value)
      });
      continue;
    }
    candidateMatches.push({
      type: "CN_LANDLINE",
      value,
      start,
      end,
      jsonPath,
      confidence: 0.94,
      validation: "cn_area_code_landline"
    });
  }

  // 7. CN Mobile
  const mobileRe = /(?<![A-Za-z0-9])((?:\+?86[\s-]?)?1[3-9]\d[\s-]?\d{4}[\s-]?\d{4})(?![A-Za-z0-9])/g;
  for (const m of text.matchAll(mobileRe)) {
    const value = m[1];
    const start = m.index;
    const end = start + value.length;
    if (isInsideExistingToken(text, start, end)) continue;
    if (isEpochTimestampCandidate(text, start, end)) {
      suppressed.push({
        detector: "CN_MOBILE",
        reason: "Suppressed 13-digit Unix millisecond timestamp",
        jsonPath,
        rawPreview: previewSnippet(value)
      });
      continue;
    }
    if (hasSkuOrOrderPrefix(text, start)) {
      suppressed.push({
        detector: "CN_MOBILE",
        reason: "Preceded by SKU/BOM/Order identifier prefix",
        jsonPath,
        rawPreview: previewSnippet(value)
      });
      continue;
    }
    candidateMatches.push({
      type: "CN_MOBILE",
      value,
      start,
      end,
      jsonPath,
      confidence: 0.95,
      validation: "cn_mobile_carrier_prefix"
    });
  }

  // Resolve overlapping spans by detector priority then length.
  candidateMatches.sort((a, b) => {
    const priDiff = (DETECTOR_PRIORITY[b.type] || 0) - (DETECTOR_PRIORITY[a.type] || 0);
    if (priDiff !== 0) return priDiff;
    return (b.end - b.start) - (a.end - a.start);
  });

  const accepted = [];
  for (const cand of candidateMatches) {
    const overlaps = accepted.some((acc) => !(cand.end <= acc.start || cand.start >= acc.end));
    if (!overlaps) {
      accepted.push(cand);
    }
  }
  accepted.sort((a, b) => a.start - b.start);

  for (const item of accepted) {
    findings.push(item);
  }

  // Filter out suppression notes that fall inside an accepted higher-priority PII finding (e.g., digits inside an IBAN).
  const cleanedSuppressed = suppressed
    .filter((s) => {
      if (typeof s._start !== "number" || typeof s._end !== "number") return true;
      return !accepted.some((acc) => s._start >= acc.start && s._end <= acc.end);
    })
    .map(({ _start, _end, ...rest }) => rest);

  // Check standalone 13-digit epoch timestamps for explicit suppression transparency.
  const epochRe = /(?<![A-Za-z0-9])(1[6-9]\d{11})(?![A-Za-z0-9])/g;
  for (const m of text.matchAll(epochRe)) {
    const value = m[1];
    const alreadyLogged = cleanedSuppressed.some((s) => s.rawPreview === previewSnippet(value));
    if (!alreadyLogged) {
      cleanedSuppressed.push({
        detector: "TIMESTAMP_GUARD",
        reason: "Suppressed 13-digit Unix millisecond timestamp",
        jsonPath,
        rawPreview: previewSnippet(value)
      });
    }
  }

  return { findings, suppressed: cleanedSuppressed };
}

function tryParseJsonPayload(payload) {
  if (payload !== null && typeof payload === "object") {
    return { isJson: true, parsed: payload, wasString: false };
  }
  if (typeof payload !== "string") {
    return { isJson: false, parsed: String(payload), wasString: false };
  }
  const trimmed = payload.trim();
  if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
    try {
      const parsed = JSON.parse(trimmed);
      return { isJson: true, parsed, wasString: true };
    } catch {
      return { isJson: false, parsed: payload, wasString: true };
    }
  }
  return { isJson: false, parsed: payload, wasString: true };
}

function matchSensitiveFieldRule(keyName) {
  const lower = String(keyName).toLowerCase();
  for (const rule of SENSITIVE_FIELD_RULES) {
    if (rule.keys.has(lower)) {
      return rule;
    }
  }
  return null;
}

export function scanPii(payload) {
  const { isJson, parsed } = tryParseJsonPayload(payload);
  const findings = [];
  const suppressedFalsePositives = [];
  const compositeAlerts = [];

  if (!isJson) {
    const text = String(parsed);
    const res = scanTextSpans(text, { jsonPath: "$" });
    findings.push(...res.findings);
    suppressedFalsePositives.push(...res.suppressed);
  } else {
    const walk = (node, currentPath, parentKey = null) => {
      if (node === null || node === undefined) return;
      if (Array.isArray(node)) {
        node.forEach((item, idx) => walk(item, `${currentPath}[${idx}]`, parentKey));
        return;
      }
      if (typeof node === "object") {
        const keys = Object.keys(node);
        const quasiPresent = keys.filter((k) => QUASI_IDENTIFIER_KEYS.has(k.toLowerCase()));
        if (quasiPresent.length >= 2) {
          compositeAlerts.push({
            type: "COMPOSITE_PII_RECORD",
            jsonPath: currentPath,
            linkedFields: quasiPresent,
            risk: quasiPresent.length >= 3 ? "high" : "medium",
            reason: "Multiple co-located personal attributes increase re-identification risk"
          });
        }
        for (const [k, v] of Object.entries(node)) {
          walk(v, `${currentPath}.${k}`, k);
        }
        return;
      }

      if (typeof node === "string" || typeof node === "number") {
        const strVal = String(node);
        const fieldRule = parentKey ? matchSensitiveFieldRule(parentKey) : null;
        if (fieldRule && strVal.trim().length > 0 && !/^\[PII_[A-Z_]+_\d+\]$/.test(strVal.trim())) {
          findings.push({
            type: fieldRule.type,
            value: strVal,
            start: 0,
            end: strVal.length,
            jsonPath: currentPath,
            fieldName: parentKey,
            confidence: 0.96,
            validation: "json_sensitive_field_schema"
          });
          return;
        }
        const res = scanTextSpans(strVal, { keyName: parentKey, jsonPath: currentPath });
        findings.push(...res.findings);
        suppressedFalsePositives.push(...res.suppressed);
      }
    };

    walk(parsed, "$");
  }

  const countsByType = {};
  for (const f of findings) {
    countsByType[f.type] = (countsByType[f.type] || 0) + 1;
  }

  return {
    inputFormat: isJson ? "json" : "text",
    hasPii: findings.length > 0 || compositeAlerts.length > 0,
    totalFindings: findings.length,
    countsByType,
    findings: findings.map((f) => ({
      type: f.type,
      jsonPath: f.jsonPath,
      fieldName: f.fieldName || null,
      preview: previewSnippet(f.value),
      length: f.value.length,
      confidence: f.confidence,
      validation: f.validation
    })),
    compositeAlerts,
    suppressedFalsePositives
  };
}

function partialMaskValue(type, rawValue) {
  const str = String(rawValue);
  switch (type) {
    case "CN_ID":
      return `${str.slice(0, 6)}********${str.slice(-4)}`;
    case "CN_MOBILE": {
      const digits = str.replace(/\D/g, "");
      const local = digits.length === 13 && digits.startsWith("86") ? digits.slice(2) : digits;
      return `${local.slice(0, 3)}****${local.slice(-4)}`;
    }
    case "CN_LANDLINE":
      return `${str.slice(0, 4)}****${str.slice(-2)}`;
    case "BANK_CARD": {
      const digits = str.replace(/[\s-]/g, "");
      return `${digits.slice(0, 4)} **** **** ${digits.slice(-4)}`;
    }
    case "EMAIL": {
      const [local, domain] = str.split("@");
      const safeLocal = local.length <= 2 ? `${local[0] || "*"}***` : `${local.slice(0, 2)}***`;
      return `${safeLocal}@${domain}`;
    }
    case "US_SSN":
      return `***-**-${str.slice(-4)}`;
    case "IBAN": {
      const compact = str.replace(/\s+/g, "");
      return `${compact.slice(0, 4)} **** **** ${compact.slice(-4)}`;
    }
    case "FIELD_NAME":
      return `${str.slice(0, 1)}***`;
    case "FIELD_ADDRESS":
      return str.length > 10 ? `${str.slice(0, 8)}***` : "***";
    case "FIELD_DOB":
      return `${str.slice(0, 4)}-**-**`;
    default:
      return previewSnippet(str);
  }
}

export class ShareFenceEngine {
  constructor() {
    this.vaults = new Map();
    this.auditLog = [];
  }

  _getOrCreateVault(vaultId) {
    if (vaultId && this.vaults.has(vaultId)) {
      return this.vaults.get(vaultId);
    }
    const id = vaultId || `sfv_${crypto.randomBytes(8).toString("hex")}`;
    const vault = {
      vaultId: id,
      key: crypto.randomBytes(32),
      createdAt: new Date().toISOString(),
      counters: new Map(),
      valueToToken: new Map(),
      tokenToSealed: new Map()
    };
    this.vaults.set(id, vault);
    return vault;
  }

  _sealValue(vault, type, rawValue) {
    const dedupKey = `${type}::${rawValue}`;
    if (vault.valueToToken.has(dedupKey)) {
      return vault.valueToToken.get(dedupKey);
    }
    const prefix = TOKEN_PREFIX_BY_TYPE[type] || "SENSITIVE";
    const nextNum = (vault.counters.get(prefix) || 0) + 1;
    vault.counters.set(prefix, nextNum);
    const token = `[PII_${prefix}_${String(nextNum).padStart(2, "0")}]`;

    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", vault.key, iv);
    const encrypted = Buffer.concat([cipher.update(String(rawValue), "utf8"), cipher.final()]);
    const authTag = cipher.getAuthTag();

    vault.valueToToken.set(dedupKey, token);
    vault.tokenToSealed.set(token, {
      type,
      token,
      iv: iv.toString("base64"),
      authTag: authTag.toString("base64"),
      ciphertext: encrypted.toString("base64"),
      sealedAt: new Date().toISOString()
    });
    return token;
  }

  _unsealValue(vault, token) {
    const entry = vault.tokenToSealed.get(token);
    if (!entry) return null;
    const decipher = crypto.createDecipheriv(
      "aes-256-gcm",
      vault.key,
      Buffer.from(entry.iv, "base64")
    );
    decipher.setAuthTag(Buffer.from(entry.authTag, "base64"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(entry.ciphertext, "base64")),
      decipher.final()
    ]);
    return {
      type: entry.type,
      value: decrypted.toString("utf8")
    };
  }

  redactPayload(payload, { vaultId = undefined, sessionId = "default-session" } = {}) {
    const vault = this._getOrCreateVault(vaultId);
    const { isJson, parsed, wasString } = tryParseJsonPayload(payload);
    const summaryByType = {};
    const suppressedFalsePositives = [];
    const tokensIssued = new Set();

    const recordToken = (type, token) => {
      summaryByType[type] = (summaryByType[type] || 0) + 1;
      tokensIssued.add(token);
    };

    const redactString = (text, keyName, jsonPath) => {
      const { findings, suppressed } = scanTextSpans(text, { keyName, jsonPath });
      suppressedFalsePositives.push(...suppressed);
      if (findings.length === 0) return text;

      let out = "";
      let cursor = 0;
      for (const f of findings) {
        out += text.slice(cursor, f.start);
        const token = this._sealValue(vault, f.type, f.value);
        recordToken(f.type, token);
        out += token;
        cursor = f.end;
      }
      out += text.slice(cursor);
      return out;
    };

    let redactedResult;
    if (!isJson) {
      redactedResult = redactString(String(parsed), null, "$");
    } else {
      const transform = (node, currentPath, parentKey = null) => {
        if (node === null || node === undefined) return node;
        if (Array.isArray(node)) {
          return node.map((item, idx) => transform(item, `${currentPath}[${idx}]`, parentKey));
        }
        if (typeof node === "object") {
          const cloned = {};
          for (const [k, v] of Object.entries(node)) {
            cloned[k] = transform(v, `${currentPath}.${k}`, k);
          }
          return cloned;
        }
        if (typeof node === "string") {
          const fieldRule = parentKey ? matchSensitiveFieldRule(parentKey) : null;
          if (fieldRule && node.trim().length > 0 && !/^\[PII_[A-Z_]+_\d+\]$/.test(node.trim())) {
            const token = this._sealValue(vault, fieldRule.type, node);
            recordToken(fieldRule.type, token);
            return token;
          }
          return redactString(node, parentKey, currentPath);
        }
        return node;
      };

      const transformed = transform(parsed, "$");
      redactedResult = wasString ? JSON.stringify(transformed, null, 2) : transformed;
    }

    const digest = crypto
      .createHash("sha256")
      .update(typeof redactedResult === "string" ? redactedResult : JSON.stringify(redactedResult))
      .digest("hex");

    const auditEntry = {
      auditId: `aud_${crypto.randomBytes(6).toString("hex")}`,
      eventType: "PRE_MODEL_REDACT",
      timestamp: new Date().toISOString(),
      sessionId,
      vaultId: vault.vaultId,
      tokenCount: tokensIssued.size,
      summaryByType,
      redactedSha256: digest
    };
    this.auditLog.push(auditEntry);

    return {
      vaultId: vault.vaultId,
      sessionId,
      inputFormat: isJson ? "json" : "text",
      redactedPayload: redactedResult,
      tokensIssued: Array.from(tokensIssued),
      tokenCount: tokensIssued.size,
      summaryByType,
      suppressedFalsePositives,
      encryptionAlgorithm: "aes-256-gcm",
      auditId: auditEntry.auditId
    };
  }

  restorePayload({ redactedPayload, vaultId, role, actorId = "unknown_actor", reason = "unspecified" }) {
    const allowedRoles = ["admin_compliance", "regional_manager", "frontline_agent"];
    if (!allowedRoles.includes(role)) {
      throw new Error(
        `Access denied: unsupported restoration role '${role}'. Allowed roles: ${allowedRoles.join(", ")}`
      );
    }

    const vault = this.vaults.get(vaultId);
    if (!vault) {
      throw new Error(`Vault handle not found: ${vaultId}`);
    }

    const tokenRe = /\[PII_[A-Z_]+_\d+\]/g;
    const tokensSeen = new Set();
    const tokensRestored = new Set();

    const accessLevel =
      role === "admin_compliance"
        ? "full_restore"
        : role === "regional_manager"
          ? "partial_masked_restore"
          : "redacted_only";

    const replaceInText = (text) =>
      text.replace(tokenRe, (token) => {
        tokensSeen.add(token);
        if (role === "frontline_agent") {
          return token;
        }
        const unsealed = this._unsealValue(vault, token);
        if (!unsealed) {
          return token;
        }
        tokensRestored.add(token);
        if (role === "admin_compliance") {
          return unsealed.value;
        }
        return partialMaskValue(unsealed.type, unsealed.value);
      });

    const isObjectInput = redactedPayload !== null && typeof redactedPayload === "object";
    const walkRestore = (node) => {
      if (node === null || node === undefined) return node;
      if (Array.isArray(node)) return node.map(walkRestore);
      if (typeof node === "object") {
        const out = {};
        for (const [k, v] of Object.entries(node)) {
          out[k] = walkRestore(v);
        }
        return out;
      }
      if (typeof node === "string") {
        return replaceInText(node);
      }
      return node;
    };

    const restoredPayload = isObjectInput
      ? walkRestore(redactedPayload)
      : replaceInText(String(redactedPayload));

    const auditEntry = {
      auditId: `aud_${crypto.randomBytes(6).toString("hex")}`,
      eventType: "ROLE_AWARE_RESTORE",
      timestamp: new Date().toISOString(),
      vaultId,
      actorId,
      role,
      reason,
      accessLevel,
      tokensMatched: tokensSeen.size,
      tokensRestored: tokensRestored.size
    };
    this.auditLog.push(auditEntry);

    return {
      vaultId,
      role,
      actorId,
      accessLevel,
      restoredPayload,
      tokensMatched: tokensSeen.size,
      tokensRestored: tokensRestored.size,
      auditEntry
    };
  }

  auditRegexGaps(payload) {
    const rawText = typeof payload === "string" ? payload : JSON.stringify(payload, null, 2);

    // Baseline naive regexes commonly seen in quick DLP scripts:
    // - No GB11643 checksum, no Luhn check, no ISO 13616 mod-97, no SKU/timestamp suppression, no JSON semantic awareness.
    const naiveRules = [
      { type: "CN_ID", regex: /\d{17}[\dXx]/g },
      { type: "CN_MOBILE", regex: /1[3-9]\d{9}/g },
      { type: "BANK_CARD", regex: /\d{16,19}/g },
      { type: "EMAIL", regex: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g },
      { type: "US_SSN", regex: /\d{3}-\d{2}-\d{4}/g }
    ];

    const naiveHits = [];
    for (const rule of naiveRules) {
      for (const m of rawText.matchAll(rule.regex)) {
        naiveHits.push({
          type: rule.type,
          raw: m[0],
          preview: previewSnippet(m[0]),
          index: m.index
        });
      }
    }

    const shareFenceReport = scanPii(payload);

    // Determine exact verified values from ShareFence by re-running span/field collection.
    const sfVerifiedValues = new Set();
    const sfDetailed = [];
    const { isJson, parsed } = tryParseJsonPayload(payload);

    const collectDetailed = (node, currentPath, parentKey = null) => {
      if (node === null || node === undefined) return;
      if (Array.isArray(node)) {
        node.forEach((item, i) => collectDetailed(item, `${currentPath}[${i}]`, parentKey));
        return;
      }
      if (typeof node === "object") {
        for (const [k, v] of Object.entries(node)) {
          collectDetailed(v, `${currentPath}.${k}`, k);
        }
        return;
      }
      if (typeof node === "string" || typeof node === "number") {
        const s = String(node);
        const fieldRule = parentKey ? matchSensitiveFieldRule(parentKey) : null;
        if (fieldRule && s.trim().length > 0) {
          sfVerifiedValues.add(s);
          sfDetailed.push({
            type: fieldRule.type,
            jsonPath: currentPath,
            raw: s,
            preview: previewSnippet(s),
            reason: `Structured JSON sensitive key '${parentKey}' missed by flat regex`
          });
          return;
        }
        const { findings } = scanTextSpans(s, { keyName: parentKey, jsonPath: currentPath });
        for (const f of findings) {
          sfVerifiedValues.add(f.value);
          sfVerifiedValues.add(f.value.replace(/[\s-]/g, ""));
          sfDetailed.push({
            type: f.type,
            jsonPath: currentPath,
            raw: f.value,
            preview: previewSnippet(f.value),
            reason: `Validated by ${f.validation}`
          });
        }
      }
    };

    if (isJson) {
      collectDetailed(parsed, "$");
    } else {
      const { findings } = scanTextSpans(rawText, { jsonPath: "$" });
      for (const f of findings) {
        sfVerifiedValues.add(f.value);
        sfVerifiedValues.add(f.value.replace(/[\s-]/g, ""));
        sfDetailed.push({
          type: f.type,
          jsonPath: "$",
          raw: f.value,
          preview: previewSnippet(f.value),
          reason: `Validated by ${f.validation}`
        });
      }
    }

    const naiveRawSet = new Set(naiveHits.map((h) => h.raw));

    const missedByNaiveRegex = sfDetailed
      .filter((item) => !naiveRawSet.has(item.raw) && !naiveRawSet.has(item.raw.replace(/[\s-]/g, "")))
      .map((item) => ({
        type: item.type,
        jsonPath: item.jsonPath,
        preview: item.preview,
        whyNaiveMissed: item.reason
      }));

    const falsePositivesCaughtByShareFence = [];
    const seenFp = new Set();
    for (const hit of naiveHits) {
      const isVerified = sfVerifiedValues.has(hit.raw);
      if (!isVerified && !seenFp.has(`${hit.type}:${hit.raw}`)) {
        seenFp.add(`${hit.type}:${hit.raw}`);
        let reason = "Failed checksum or context validation";
        if (/^1[6-9]\d{10,12}$/.test(hit.raw)) {
          reason = "Timestamp/epoch digits wrongly matched as phone number";
        } else if (hit.type === "CN_ID") {
          reason = "18-digit sequence failed GB11643-1999 checksum or came from order/SKU context";
        } else if (hit.type === "BANK_CARD") {
          reason = "Digit sequence failed Luhn/BIN validation or came from SKU/order ID";
        } else if (hit.type === "US_SSN") {
          reason = "Invalid SSA range or part-code format";
        } else if (hit.type === "CN_MOBILE") {
          reason = "11-digit subsequence inside SKU, order ID, timestamp, or CN ID";
        }
        falsePositivesCaughtByShareFence.push({
          naiveType: hit.type,
          preview: hit.preview,
          reason
        });
      }
    }

    return {
      inputFormat: shareFenceReport.inputFormat,
      naiveRegexHitCount: naiveHits.length,
      shareFenceFindingCount: shareFenceReport.totalFindings,
      compositeAlertCount: shareFenceReport.compositeAlerts.length,
      missedByNaiveRegex,
      falsePositivesCaughtByShareFence,
      compositeAlerts: shareFenceReport.compositeAlerts,
      suppressedByShareFence: shareFenceReport.suppressedFalsePositives,
      verdict:
        missedByNaiveRegex.length > 0 || falsePositivesCaughtByShareFence.length > 0
          ? "NAIVE_REGEX_INSUFFICIENT"
          : "PARITY_ON_SAMPLE"
    };
  }

  getAuditLog() {
    return [...this.auditLog];
  }
}
