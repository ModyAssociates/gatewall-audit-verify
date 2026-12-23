#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { verifyNdjsonString } from "../src/index.mjs";

function printHelp() {
  console.log(`Usage: gatewall-audit-verify <file.ndjson> [options]

Offline cryptographic verifier for Gatewall Cloudflare R2 daily NDJSON SHA-256 audit chains.
Specification: https://gatewall.io/guides/tamper-evident-sha256-audit-logs-cloudflare-r2

Options:
  --expected-head <sha256>  Assert the final record_sha256_hash matches a published dossier root
  --json                    Print machine-readable JSON output
  -h, --help                Show this help text
`);
}

const args = process.argv.slice(2);
if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
  printHelp();
  process.exit(args.length === 0 ? 1 : 0);
}

let filePath = null;
let expectedHead;
let jsonMode = false;

for (let i = 0; i < args.length; i++) {
  const arg = args[i];
  if (arg === "--json") {
    jsonMode = true;
  } else if (arg === "--expected-head") {
    expectedHead = args[++i];
    if (!expectedHead) {
      console.error("Error: --expected-head requires a 64-character hex SHA-256 value.");
      process.exit(1);
    }
  } else if (!arg.startsWith("-")) {
    filePath = arg;
  } else {
    console.error(`Error: Unknown option "${arg}"`);
    process.exit(1);
  }
}

if (!filePath) {
  console.error("Error: Missing path to NDJSON audit log file.");
  process.exit(1);
}

try {
  const raw = readFileSync(filePath, "utf8");
  const result = verifyNdjsonString(raw, { expectedHead });

  if (jsonMode) {
    console.log(JSON.stringify(result, null, 2));
  } else if (result.valid) {
    console.log(`VALID CHAIN (${result.count} records, zero-PII verified)`);
    if (result.tenantId) console.log(`Tenant ID : ${result.tenantId}`);
    console.log(`Head Hash : ${result.headHash}`);
  } else {
    console.error(`INVALID CHAIN at index ${result.brokenAtIndex}`);
    console.error(`Reason    : ${result.reason}`);
    console.error(`Last Good : ${result.headHash}`);
  }

  process.exit(result.valid ? 0 : 1);
} catch (err) {
  const message = err instanceof Error ? err.message : String(err);
  if (jsonMode) {
    console.log(JSON.stringify({ valid: false, error: message }, null, 2));
  } else {
    console.error(`Verification failed: ${message}`);
  }
  process.exit(1);
}
