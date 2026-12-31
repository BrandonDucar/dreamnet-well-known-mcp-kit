#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brandon Ducar (Sole Proprietor)
/**
 * CLI for dreamnet-well-known-mcp-kit
 * Usage:
 *   dreamnet-mcp-audit --scan <dir> [--max-depth <n>]
 *   dreamnet-mcp-audit --generate-well-known [--timestamp <iso>] [--out <dir>]
 */
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  MCP_PROTOCOL_VERSION,
  A2A_PROTOCOL_VERSION,
  buildWellKnownDiscoveryBundle,
  validateWellKnownDiscoveryBundle,
  scanDirectoryForFastApiMcp
} from "../src/index.mjs";

function printHelp() {
  process.stdout.write(
    [
      "dreamnet-mcp-audit — FastAPI app.mcp() Auth-Gap Auditor & Triple /.well-known/ Generator",
      "",
      "Usage:",
      "  dreamnet-mcp-audit --scan <dir> [--max-depth <n>]",
      "  dreamnet-mcp-audit --generate-well-known [--timestamp <iso>] [--out <dir>]",
      "  dreamnet-mcp-audit --help",
      "",
      "Options:",
      "  --scan <dir>             Scan Python files in <dir> for FastAPI app.mcp() auth-dependency gaps",
      "  --max-depth <n>          Maximum directory recursion depth for --scan (default: 6)",
      "  --generate-well-known    Generate and validate the Triple /.well-known/ discovery bundle",
      "  --timestamp <iso>        Optional UTC ISO-8601 timestamp for generated cards",
      "  --out <dir>              Write mcp.json, agent-card.json, and ai-catalog.json to <dir>",
      ""
    ].join("\n")
  );
}

export function runCli(argv) {
  let scanDir = null;
  let maxDepth = 6;
  let generateWellKnown = false;
  let timestamp = null;
  let outDir = null;

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--help" || a === "-h") {
      printHelp();
      return 0;
    } else if (a === "--scan") {
      scanDir = argv[++i];
      if (!scanDir) throw new Error("Missing directory argument for --scan");
    } else if (a === "--max-depth") {
      maxDepth = Number.parseInt(argv[++i], 10);
      if (!Number.isInteger(maxDepth) || maxDepth < 0) throw new Error("Invalid --max-depth");
    } else if (a === "--generate-well-known") {
      generateWellKnown = true;
    } else if (a === "--timestamp") {
      timestamp = argv[++i];
      if (!timestamp) throw new Error("Missing ISO timestamp for --timestamp");
    } else if (a === "--out") {
      outDir = argv[++i];
      if (!outDir) throw new Error("Missing directory argument for --out");
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }

  if ((scanDir && generateWellKnown) || (!scanDir && !generateWellKnown)) {
    printHelp();
    return 2;
  }

  if (scanDir) {
    const absDir = path.resolve(scanDir);
    if (!fs.existsSync(absDir) || !fs.statSync(absDir).isDirectory()) {
      throw new Error(`Directory not found: ${path.basename(absDir)}`);
    }
    const scan = scanDirectoryForFastApiMcp(absDir, { maxDepth });
    const verdict = scan.gap_count === 0 ? "PASS" : "GAP";
    process.stdout.write(
      JSON.stringify(
        {
          ok: scan.gap_count === 0,
          verdict,
          target_basename: path.basename(absDir),
          files_matched: scan.files_matched,
          gap_count: scan.gap_count,
          results: scan.results
        },
        null,
        2
      ) + "\n"
    );
    return scan.gap_count === 0 ? 0 : 1;
  }

  const opts = timestamp ? { generated_at_utc: timestamp } : {};
  const bundle = buildWellKnownDiscoveryBundle(opts);
  const validation = validateWellKnownDiscoveryBundle(bundle);
  if (!validation.ok) {
    process.stderr.write(JSON.stringify({ ok: false, errors: validation.errors }, null, 2) + "\n");
    return 1;
  }

  if (outDir) {
    const absOut = path.resolve(outDir);
    fs.mkdirSync(absOut, { recursive: true });
    const written = [];
    for (const [wkPath, payload] of Object.entries(bundle.files)) {
      const name = path.posix.basename(wkPath);
      fs.writeFileSync(path.join(absOut, name), JSON.stringify(payload, null, 2) + "\n", "utf8");
      written.push(name);
    }
    process.stdout.write(
      JSON.stringify(
        {
          ok: true,
          mcp_protocol_version: MCP_PROTOCOL_VERSION,
          a2a_protocol_version: A2A_PROTOCOL_VERSION,
          bundle_sha256: bundle.bundle_sha256,
          files_written: written
        },
        null,
        2
      ) + "\n"
    );
    return 0;
  }

  process.stdout.write(JSON.stringify({ ok: true, validation: { ok: validation.ok, errors: validation.errors }, bundle }, null, 2) + "\n");
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    process.exit(runCli(process.argv.slice(2)));
  } catch (err) {
    process.stderr.write(JSON.stringify({ error: "CLI_ERROR", message: err.message }) + "\n");
    process.exit(2);
  }
}
