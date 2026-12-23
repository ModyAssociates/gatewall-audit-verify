# `@gatewall/audit-verify`

Zero-dependency offline cryptographic verifier (CLI + ESM library) for **Cloudflare R2 SHA-256 hash-chained zero-PII age-verification NDJSON audit logs** produced by [Gatewall](https://gatewall.io).

Any engineer, acquiring bank, or regulator can download daily `{tenantId}/{YYYY}/{MM}/{DD}.ndjson` files from Cloudflare R2 and verify log integrity completely offline—without trusting any dashboard or control plane.

- **Full Specification:** [Tamper-Evident SHA-256 Hash-Chained Audit Logs on Cloudflare R2](https://gatewall.io/guides/tamper-evident-sha256-audit-logs-cloudflare-r2)
- **Live Edge Simulator:** [gatewall.io/#simulator](https://gatewall.io/#simulator)
- **Zero External Dependencies:** Uses only Node.js built-in `node:crypto` and `node:fs` (Node 18+).

---

## Quick Start (CLI)

```bash
# Verify a daily R2 NDJSON audit chain
node bin/cli.mjs examples/valid-chain.ndjson

# Pin verification against the published monthly PDF dossier root digest
node bin/cli.mjs examples/valid-chain.ndjson \
  --expected-head <64-char-sha256-hex>

# Machine-readable JSON output for CI or compliance pipelines
node bin/cli.mjs examples/valid-chain.ndjson --json
```

Exit codes:
- `0` — Entire chain is cryptographically valid, monotonic, single-tenant, and zero-PII.
- `1` — Tampering, missing/reordered lines, cross-tenant injection, out-of-order timestamps, PII violation, or head-hash mismatch detected.

---

## Programmatic Usage (ESM)

```js
import { readFileSync } from "node:fs";
import { verifyNdjsonString } from "@gatewall/audit-verify";

const raw = readFileSync("./2026-12-16.ndjson", "utf8");
const result = verifyNdjsonString(raw, {
  expectedHead: process.env.EXPECTED_HEAD_SHA256,
});

if (!result.valid) {
  throw new Error(`Tampered at line ${result.brokenAtIndex}: ${result.reason}`);
}

console.log(`Verified ${result.count} records. Head hash: ${result.headHash}`);
```

---

## What the Verifier Checks

Each line in a daily Cloudflare R2 NDJSON ledger must conform to Gatewall's 11-field `AuditRecord` contract:

| Check | Failure Caught |
| --- | --- |
| **Strict 11-field schema** | Malformed UUIDs, invalid vendor/status enums, oversized receipt IDs |
| **Recursive zero-PII guard** | Rejects 17 forbidden PII keys (`ip`, `client_ip`, `email`, `dob`, `passport`, `selfie`, etc.) |
| **Single-tenant consistency** | Rejects cross-tenant record injection across lines in a daily file |
| **Monotonic ISO-8601 UTC timestamps** | Catches backdated or out-of-order log insertions |
| **Unbroken `GENESIS` -> head chain** | Catches deleted, inserted, or reordered lines via `prev_sha256_hash` |
| **Canonical 10-field SHA-256 recomputation** | Catches single-bit field alterations (`FAILED` -> `VERIFIED`, `region_code`, `check_mode`, etc.) |
| **Optional `--expected-head` pinning** | Proves the exported NDJSON file matches the root digest published in monthly bank-ready audit PDFs |

---

## Canonical 10-Field Serialization Order

To guarantee identical SHA-256 digests across Cloudflare Workers, Node.js, and third-party auditor scripts, `canonicalizeAuditPayload()` serializes the 10 unsigned fields in exact key order before calling `JSON.stringify()`:

1. `event_id`
2. `tenant_id`
3. `hostname`
4. `region_code`
5. `vendor`
6. `vendor_receipt_id`
7. `check_mode`
8. `status`
9. `timestamp`
10. `prev_sha256_hash` (`"GENESIS"` on line 0, prior line's `record_sha256_hash` thereafter)

---

## Running Tests

```bash
npm test
```

## License

MIT © 2026 [Mody & Associates, Inc. (Gatewall)](https://gatewall.io)
