import { createHash, randomUUID } from "node:crypto";

export const GENESIS_HASH = "GENESIS";

export const VENDORS = new Set(["yoti", "verifymy", "ondato", "agego"]);
export const CHECK_MODES = new Set(["NONE", "AGE_ESTIMATION", "STRICT_ID"]);
export const AUDIT_STATUSES = new Set(["VERIFIED", "FAILED", "EXPIRED"]);

export const FORBIDDEN_PII_KEYS = new Set([
  "ip",
  "ip_address",
  "client_ip",
  "email",
  "name",
  "full_name",
  "first_name",
  "last_name",
  "dob",
  "date_of_birth",
  "ssn",
  "passport",
  "id_number",
  "selfie",
  "image",
  "credit_card",
  "card_number",
]);

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;
const PREV_HASH_REGEX = /^(?:GENESIS|[0-9a-f]{64})$/;
const ISO_8601_TIMESTAMP_REGEX =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

/**
 * Compute lowercase hex SHA-256 digest of a UTF-8 string.
 * @param {string} input
 * @returns {string}
 */
export function sha256Hex(input) {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/**
 * Deterministic 10-field canonical JSON serialization matching
 * Gatewall's production edge Worker specification.
 * @param {Record<string, unknown>} record
 * @returns {string}
 */
export function canonicalizeAuditPayload(record) {
  return JSON.stringify({
    event_id: record.event_id,
    tenant_id: record.tenant_id,
    hostname: record.hostname,
    region_code: record.region_code,
    vendor: record.vendor,
    vendor_receipt_id: record.vendor_receipt_id,
    check_mode: record.check_mode,
    status: record.status,
    timestamp: record.timestamp,
    prev_sha256_hash: record.prev_sha256_hash,
  });
}

/**
 * Recursively verify that a record contains zero forbidden PII keys.
 * @param {unknown} value
 * @param {WeakSet<object>} [seen]
 * @returns {string | null} First offending key name, or null if clean.
 */
export function findForbiddenPiiKey(value, seen = new WeakSet()) {
  if (!value || typeof value !== "object") return null;
  if (seen.has(value)) return null;
  seen.add(value);

  if (Array.isArray(value)) {
    for (const item of value) {
      const hit = findForbiddenPiiKey(item, seen);
      if (hit) return hit;
    }
    return null;
  }

  for (const [key, nested] of Object.entries(value)) {
    if (FORBIDDEN_PII_KEYS.has(key.toLowerCase())) {
      return key;
    }
    const hit = findForbiddenPiiKey(nested, seen);
    if (hit) return hit;
  }
  return null;
}

/**
 * Validate a parsed object against Gatewall's strict 11-field AuditRecord contract.
 * @param {unknown} record
 * @returns {{ ok: true } | { ok: false, error: string }}
 */
export function validateAuditRecord(record) {
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    return { ok: false, error: "Record must be a JSON object" };
  }

  const piiKey = findForbiddenPiiKey(record);
  if (piiKey) {
    return { ok: false, error: `Zero-PII violation: forbidden field "${piiKey}"` };
  }

  const r = /** @type {Record<string, unknown>} */ (record);

  if (typeof r.event_id !== "string" || !UUID_REGEX.test(r.event_id)) {
    return { ok: false, error: "Invalid event_id (expected UUID)" };
  }
  if (typeof r.tenant_id !== "string" || !UUID_REGEX.test(r.tenant_id)) {
    return { ok: false, error: "Invalid tenant_id (expected UUID)" };
  }
  if (typeof r.hostname !== "string" || r.hostname.length < 1) {
    return { ok: false, error: "Invalid hostname" };
  }
  if (typeof r.region_code !== "string" || r.region_code.length < 1) {
    return { ok: false, error: "Invalid region_code" };
  }
  if (typeof r.vendor !== "string" || !VENDORS.has(r.vendor)) {
    return { ok: false, error: `Invalid vendor "${String(r.vendor)}"` };
  }
  if (
    typeof r.vendor_receipt_id !== "string" ||
    r.vendor_receipt_id.length < 1 ||
    r.vendor_receipt_id.length > 64
  ) {
    return { ok: false, error: "Invalid vendor_receipt_id (expected 1-64 chars)" };
  }
  if (typeof r.check_mode !== "string" || !CHECK_MODES.has(r.check_mode)) {
    return { ok: false, error: `Invalid check_mode "${String(r.check_mode)}"` };
  }
  if (typeof r.status !== "string" || !AUDIT_STATUSES.has(r.status)) {
    return { ok: false, error: `Invalid status "${String(r.status)}"` };
  }
  if (
    typeof r.timestamp !== "string" ||
    !ISO_8601_TIMESTAMP_REGEX.test(r.timestamp) ||
    Number.isNaN(Date.parse(r.timestamp))
  ) {
    return { ok: false, error: "Invalid ISO-8601 UTC timestamp" };
  }
  if (
    typeof r.prev_sha256_hash !== "string" ||
    !PREV_HASH_REGEX.test(r.prev_sha256_hash)
  ) {
    return {
      ok: false,
      error: "prev_sha256_hash must be GENESIS or 64-char lowercase hex SHA-256",
    };
  }
  if (
    typeof r.record_sha256_hash !== "string" ||
    !SHA256_HEX_REGEX.test(r.record_sha256_hash)
  ) {
    return {
      ok: false,
      error: "record_sha256_hash must be 64-char lowercase hex SHA-256",
    };
  }

  return { ok: true };
}

/**
 * Helper to build a valid SHA-256 chained audit record (for fixtures & tests).
 * @param {Record<string, unknown>} input
 * @param {string} [prevHash]
 */
export function buildChainedAuditRecord(input, prevHash = GENESIS_HASH) {
  const piiKey = findForbiddenPiiKey(input);
  if (piiKey) {
    throw new Error(`Zero-PII violation: forbidden audit field "${piiKey}"`);
  }

  const unsigned = {
    event_id: input.event_id ?? randomUUID(),
    tenant_id: input.tenant_id,
    hostname: input.hostname,
    region_code: input.region_code,
    vendor: input.vendor,
    vendor_receipt_id: input.vendor_receipt_id,
    check_mode: input.check_mode,
    status: input.status,
    timestamp: input.timestamp ?? new Date().toISOString(),
    prev_sha256_hash: prevHash || GENESIS_HASH,
  };

  const record = {
    ...unsigned,
    record_sha256_hash: sha256Hex(canonicalizeAuditPayload(unsigned)),
  };

  const validation = validateAuditRecord(record);
  if (!validation.ok) {
    throw new Error(validation.error);
  }
  return record;
}

/**
 * Parse newline-delimited JSON (NDJSON) into raw objects.
 * @param {string} raw
 * @returns {Record<string, unknown>[]}
 */
export function parseNdjson(raw) {
  const lines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  return lines.map((line, index) => {
    try {
      return JSON.parse(line);
    } catch {
      throw new Error(`Malformed JSON on audit NDJSON line ${index + 1}`);
    }
  });
}

/**
 * Verify an array of AuditRecord objects offline.
 * Checks schema validity, zero-PII invariants, single-tenant isolation,
 * monotonic timestamps, unbroken GENESIS -> head hash links, and SHA-256 digests.
 *
 * @param {Record<string, unknown>[]} records
 * @param {{ expectedHead?: string }} [options]
 */
export function verifyAuditChain(records, options = {}) {
  if (records.length === 0) {
    const emptyValid =
      !options.expectedHead || options.expectedHead === GENESIS_HASH;
    return {
      valid: emptyValid,
      count: 0,
      brokenAtIndex: emptyValid ? null : 0,
      ...(emptyValid
        ? {}
        : {
            reason: `Expected head hash ${options.expectedHead}, but chain is empty (GENESIS)`,
          }),
      headHash: GENESIS_HASH,
    };
  }

  let expectedPrev = GENESIS_HASH;
  let expectedTenantId = null;
  let prevTimestampMs = null;

  for (let i = 0; i < records.length; i++) {
    const rec = records[i];
    const check = validateAuditRecord(rec);
    if (!check.ok) {
      return {
        valid: false,
        count: records.length,
        brokenAtIndex: i,
        reason: `Invalid audit record at index ${i}: ${check.error}`,
        headHash: expectedPrev,
      };
    }

    if (expectedTenantId === null) {
      expectedTenantId = rec.tenant_id;
    } else if (rec.tenant_id !== expectedTenantId) {
      return {
        valid: false,
        count: records.length,
        brokenAtIndex: i,
        reason: `Tenant ID mismatch at index ${i}: expected ${expectedTenantId}, got ${rec.tenant_id}`,
        headHash: expectedPrev,
      };
    }

    const currentTsMs = Date.parse(/** @type {string} */ (rec.timestamp));
    if (prevTimestampMs !== null && currentTsMs < prevTimestampMs) {
      return {
        valid: false,
        count: records.length,
        brokenAtIndex: i,
        reason: `Out-of-order timestamp at index ${i}: ${rec.timestamp}`,
        headHash: expectedPrev,
      };
    }

    if (rec.prev_sha256_hash !== expectedPrev) {
      return {
        valid: false,
        count: records.length,
        brokenAtIndex: i,
        reason: `Broken chain link at index ${i}: expected prev_sha256_hash=${expectedPrev}, got ${rec.prev_sha256_hash}`,
        headHash: expectedPrev,
      };
    }

    const recomputed = sha256Hex(canonicalizeAuditPayload(rec));
    if (recomputed !== rec.record_sha256_hash) {
      return {
        valid: false,
        count: records.length,
        brokenAtIndex: i,
        reason: `SHA-256 hash mismatch at index ${i} (event ${rec.event_id})`,
        headHash: expectedPrev,
      };
    }

    expectedPrev = /** @type {string} */ (rec.record_sha256_hash);
    prevTimestampMs = currentTsMs;
  }

  if (options.expectedHead && expectedPrev !== options.expectedHead) {
    return {
      valid: false,
      count: records.length,
      brokenAtIndex: records.length - 1,
      reason: `Final head hash mismatch: expected ${options.expectedHead}, computed ${expectedPrev}`,
      headHash: expectedPrev,
    };
  }

  return {
    valid: true,
    count: records.length,
    brokenAtIndex: null,
    headHash: expectedPrev,
    tenantId: expectedTenantId,
  };
}

/**
 * Convenience wrapper to parse and verify raw NDJSON text.
 * @param {string} raw
 * @param {{ expectedHead?: string }} [options]
 */
export function verifyNdjsonString(raw, options = {}) {
  const records = parseNdjson(raw);
  return verifyAuditChain(records, options);
}
