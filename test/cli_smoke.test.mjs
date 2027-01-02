import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const BIN_PATH = fileURLToPath(new URL("../bin/dreamnet-mcp-audit.mjs", import.meta.url));

test("CLI smoke: --generate-well-known emits valid triple bundle and --scan detects FastAPI app.mcp() auth gaps", () => {
  const wkOut = JSON.parse(execFileSync(process.execPath, [BIN_PATH, "--generate-well-known"], { encoding: "utf8" }));
  assert.equal(wkOut.ok, true);
  assert.equal(wkOut.validation.ok, true);
  assert.ok(wkOut.bundle.files["/.well-known/mcp.json"]);
  assert.ok(wkOut.bundle.files["/.well-known/agent-card.json"]);
  assert.ok(wkOut.bundle.files["/.well-known/ai-catalog.json"]);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dn-mcp-cli-"));
  try {
    const gapDir = path.join(tmp, "gap_app");
    fs.mkdirSync(gapDir);
    fs.writeFileSync(
      path.join(gapDir, "server.py"),
      [
        "from fastapi import FastAPI, Depends",
        "app = FastAPI()",
        "@app.get('/items', dependencies=[Depends(require_user)])",
        "def items(): return []",
        "app.mcp(name='unprotected-mcp')"
      ].join("\n"),
      "utf8"
    );

    let gapExit = 0;
    let gapJson = null;
    try {
      execFileSync(process.execPath, [BIN_PATH, "--scan", gapDir], { encoding: "utf8" });
    } catch (err) {
      gapExit = err.status;
      gapJson = JSON.parse(err.stdout);
    }
    assert.equal(gapExit, 1);
    assert.equal(gapJson.verdict, "GAP");
    assert.equal(gapJson.gap_count, 1);

    const safeDir = path.join(tmp, "safe_app");
    fs.mkdirSync(safeDir);
    fs.writeFileSync(
      path.join(safeDir, "server.py"),
      [
        "from fastapi import FastAPI",
        "app = FastAPI()",
        "app.mcp(name='protected-mcp', token_verifier=verify_rfc8693)"
      ].join("\n"),
      "utf8"
    );
    const safeOut = JSON.parse(execFileSync(process.execPath, [BIN_PATH, "--scan", safeDir], { encoding: "utf8" }));
    assert.equal(safeOut.ok, true);
    assert.equal(safeOut.verdict, "PASS");
    assert.equal(safeOut.gap_count, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
