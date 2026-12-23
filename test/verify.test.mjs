import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  GENESIS_HASH,
  buildChainedAuditRecord,
  verifyAuditChain,
  verifyNdjsonString,
} from "../src/index.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLI_PATH = join(__dirname, "..", "bin", "cli.mjs");
const VALID_FIXTURE = join(__dirname, "..", "examples", "valid-chain.ndjson");
const TAMPERED_FIXTURE = join(__dirname, "..", "examples", "tampered-chain.ndjson");

const TENANT_A = "11111111-1111-4111-8111-111111111111";
const TENANT_B = "22222222-2222-4222-8222-222222222222";

function makeValidChain() {
  const r1 = buildChainedAuditRecord(
    {
      event_id: "5f8e1a20-4b21-4a9e-8c11-0f42d3e91001",
      tenant_id: TENANT_A,
      hostname: "app.example.com",
      region_code: "US-TX",
      vendor: "yoti",
      vendor_receipt_id: "yoti_rcpt_9a41f0c2",
      check_mode: "STRICT_ID",
      status: "VERIFIED",
      timestamp: "2026-12-16T08:14:22.104Z",
    },
    GENESIS_HASH
  );

  const r2 = buildChainedAuditRecord(
    {
      event_id: "6c9f2b31-5c32-4baf-9d22-1a53e4fa2002",
      tenant_id: TENANT_A,
      hostname: "app.example.com",
      region_code: "GB",
      vendor: "verifymy",
      vendor_receipt_id: "vma_20261216_7718a",
      check_mode: "AGE_ESTIMATION",
      status: "FAILED",
      timestamp: "2026-12-16T08:15:09.842Z",
    },
    r1.record_sha256_hash
  );

  const r3 = buildChainedAuditRecord(
    {
      event_id: "7d0a3c42-6d43-4cb0-ae33-2b64f50b3003",
      tenant_id: TENANT_A,
      hostname: "app.example.com",
      region_code: "AU",
      vendor: "ondato",
      vendor_receipt_id: "ondato_rcpt_3301c",
      check_mode: "STRICT_ID",
      status: "VERIFIED",
      timestamp: "2026-12-16T08:19:45.001Z",
    },
    r2.record_sha256_hash
  );

  return [r1, r2, r3];
}

test("verifies a valid 3-record GENESIS-anchored SHA-256 chain", () => {
  const chain = makeValidChain();
  const res = verifyAuditChain(chain);
  assert.equal(res.valid, true);
  assert.equal(res.count, 3);
  assert.equal(res.brokenAtIndex, null);
  assert.equal(res.headHash, chain[2].record_sha256_hash);
});

test("detects silent status tampering (FAILED -> VERIFIED)", () => {
  const chain = makeValidChain();
  chain[1] = { ...chain[1], status: "VERIFIED" };
  const res = verifyAuditChain(chain);
  assert.equal(res.valid, false);
  assert.equal(res.brokenAtIndex, 1);
  assert.match(res.reason, /SHA-256 hash mismatch/);
});

test("detects deleted middle record (broken prev_sha256_hash link)", () => {
  const chain = makeValidChain();
  const res = verifyAuditChain([chain[0], chain[2]]);
  assert.equal(res.valid, false);
  assert.equal(res.brokenAtIndex, 1);
  assert.match(res.reason, /Broken chain link/);
});

test("detects cross-tenant record injection", () => {
  const chain = makeValidChain();
  const rogue = buildChainedAuditRecord(
    {
      event_id: "8e1b4d53-7e54-4dc1-bf44-3c75a61c4004",
      tenant_id: TENANT_B,
      hostname: "evil.example.com",
      region_code: "US-TX",
      vendor: "yoti",
      vendor_receipt_id: "yoti_rogue_1",
      check_mode: "STRICT_ID",
      status: "VERIFIED",
      timestamp: "2026-12-16T08:20:00.000Z",
    },
    chain[2].record_sha256_hash
  );
  const res = verifyAuditChain([...chain, rogue]);
  assert.equal(res.valid, false);
  assert.equal(res.brokenAtIndex, 3);
  assert.match(res.reason, /Tenant ID mismatch/);
});

test("detects non-monotonic backdated timestamp", () => {
  const chain = makeValidChain();
  const backdated = buildChainedAuditRecord(
    {
      event_id: "9f2c5e64-8f65-4ed2-8a55-4d86b72d5005",
      tenant_id: TENANT_A,
      hostname: "app.example.com",
      region_code: "GB",
      vendor: "yoti",
      vendor_receipt_id: "yoti_backdated_1",
      check_mode: "AGE_ESTIMATION",
      status: "VERIFIED",
      timestamp: "2026-12-16T08:10:00.000Z",
    },
    chain[2].record_sha256_hash
  );
  const res = verifyAuditChain([...chain, backdated]);
  assert.equal(res.valid, false);
  assert.equal(res.brokenAtIndex, 3);
  assert.match(res.reason, /Out-of-order timestamp/);
});

test("rejects forbidden PII keys before accepting a record", () => {
  const chain = makeValidChain();
  chain[0] = { ...chain[0], client_ip: "203.0.113.42" };
  const res = verifyAuditChain(chain);
  assert.equal(res.valid, false);
  assert.equal(res.brokenAtIndex, 0);
  assert.match(res.reason, /Zero-PII violation/);
});

test("validates --expected-head root digest matching", () => {
  const chain = makeValidChain();
  const ndjson = chain.map((r) => JSON.stringify(r)).join("\n") + "\n";

  const pass = verifyNdjsonString(ndjson, {
    expectedHead: chain[2].record_sha256_hash,
  });
  assert.equal(pass.valid, true);

  const fail = verifyNdjsonString(ndjson, {
    expectedHead: "0".repeat(64),
  });
  assert.equal(fail.valid, false);
  assert.match(fail.reason, /Final head hash mismatch/);
});

test("CLI exits 0 on valid fixture and 1 on tampered fixture", () => {
  const out = execFileSync(process.execPath, [CLI_PATH, VALID_FIXTURE, "--json"], {
    encoding: "utf8",
  });
  const parsed = JSON.parse(out);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.count, 3);

  assert.throws(
    () =>
      execFileSync(process.execPath, [CLI_PATH, TAMPERED_FIXTURE, "--json"], {
        encoding: "utf8",
        stdio: "pipe",
      }),
    (err) => err.status === 1
  );
});
