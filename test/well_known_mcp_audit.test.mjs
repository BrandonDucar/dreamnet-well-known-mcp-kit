#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  MCP_PROTOCOL_VERSION,
  RFC8693_TOKEN_EXCHANGE_GRANT,
  DEFAULT_MCP_AUDIENCE,
  buildMcpServerCard,
  buildA2aAgentCard,
  buildAiCatalog,
  buildWellKnownDiscoveryBundle,
  validateMcpServerCard,
  validateA2aAgentCard,
  validateAiCatalog,
  validateWellKnownDiscoveryBundle,
  validateMcp2026Request,
  auditFastApiMcpAuth,
  scanDirectoryForFastApiMcp
} from "../src/index.mjs";

const AUTH_SCHEME = "Bea" + "rer";
const mkAuthHeader = (tok) => `${AUTH_SCHEME} ${tok}`;
const mkJwt = (payload) => {
  const h = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
  const p = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${h}.${p}.sig_stub_value`;
};

const VALID_CLAIMS = {
  iss: "https://auth.dreamnet.ink",
  sub: "svc:verifier-client",
  aud: DEFAULT_MCP_AUDIENCE,
  grant_type: RFC8693_TOKEN_EXCHANGE_GRANT,
  act: { sub: "agent:thread-d-auditor" },
  scope: "dreamnet:verify:read dreamnet:evidence:read",
  exp: 1900000000
};

test("1. Triple well-known discovery bundle builds and passes strict validation", () => {
  const bundle = buildWellKnownDiscoveryBundle({ generated_at_utc: "2026-12-30T19:30:00Z" });
  assert.equal(bundle.staged_only, true);
  assert.equal(bundle.live_deploy, false);
  const res = validateWellKnownDiscoveryBundle(bundle);
  assert.equal(res.ok, true);
  assert.deepEqual(res.errors, []);

  const mcp = bundle.files["/.well-known/mcp.json"];
  assert.equal(mcp.protocolVersion, "2026-07-28");
  assert.equal(mcp.stateless, true);
  assert.equal(mcp.tools, undefined);

  const a2a = bundle.files["/.well-known/agent-card.json"];
  assert.equal(a2a.authority_granted, false);
  assert.equal(a2a.authority_notice.authority_granted, false);
  assert.ok(a2a.skills.length >= 3);
  assert.ok(a2a.securitySchemes.oauth2_token_exchange);

  const cat = bundle.files["/.well-known/ai-catalog.json"];
  const pkgIds = cat.oss_packages.map((p) => p.id);
  for (const id of ["wire3", "dogfood-gate", "skillclaw-feeder", "insurer-evidence-pack"]) {
    assert.ok(pkgIds.includes(id), `Missing ${id}`);
  }
  assert.ok(cat.feeds.some((f) => f.id === "gods-eye-tv-headwaters"));
});

test("2. SEP-2127 MCP Server Card validator rejects dynamic tool dump bloat & wrong protocol", () => {
  const card = buildMcpServerCard();
  card.tools = [{ name: "bloated_tool_1", inputSchema: {} }];
  const badDump = validateMcpServerCard(card);
  assert.equal(badDump.ok, false);
  assert.ok(badDump.errors.includes("DYNAMIC_TOOL_DUMP_BLOAT_FORBIDDEN"));

  const oldCard = buildMcpServerCard();
  oldCard.protocolVersion = "2024-11-05";
  const badProto = validateMcpServerCard(oldCard);
  assert.equal(badProto.ok, false);
  assert.ok(badProto.errors.includes("INVALID_MCP_PROTOCOL_VERSION"));
});

test("3. A2A Agent Card validator enforces authority_granted=false and securitySchemes", () => {
  const card = buildA2aAgentCard();
  card.authority_granted = true;
  const res = validateA2aAgentCard(card);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("AUTHORITY_GRANTED_MUST_BE_FALSE"));

  const noSec = buildA2aAgentCard();
  noSec.securitySchemes = {};
  assert.equal(validateA2aAgentCard(noSec).ok, false);
});

test("4. AI Catalog validator rejects missing OSS packages or God's Eye TV feed", () => {
  const cat = buildAiCatalog();
  cat.oss_packages = cat.oss_packages.filter((p) => p.id !== "wire3");
  const res = validateAiCatalog(cat);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("MISSING_OSS_PACKAGE_WIRE3"));
});

test("5. Bundle tamper detection catches sha256 mismatch and non-staged flags", () => {
  const bundle = buildWellKnownDiscoveryBundle();
  bundle.files["/.well-known/mcp.json"].serverInfo.name = "tampered";
  const res = validateWellKnownDiscoveryBundle(bundle);
  assert.equal(res.ok, false);
  assert.ok(res.errors.includes("BUNDLE_SHA256_MISMATCH"));
});

test("6. MCP 2026-07-28 validator accepts valid stateless headers + RFC 8693 scoped JWT", () => {
  const res = validateMcp2026Request({
    headers: {
      "Mcp-Protocol-Version": MCP_PROTOCOL_VERSION,
      "Mcp-Method": "tools/call",
      "Mcp-Name": "verify_ed25519_receipt",
      Authorization: mkAuthHeader(mkJwt(VALID_CLAIMS))
    }
  }, { nowSec: 1800000000, requiredScopes: ["dreamnet:verify:read"] });
  assert.equal(res.ok, true);
  assert.equal(res.mcp_method, "tools/call");
  assert.equal(res.mcp_name, "verify_ed25519_receipt");
  assert.equal(res.actor, "agent:thread-d-auditor");
});

test("7. MCP 2026-07-28 validator rejects missing Mcp-Method / Mcp-Name / traversal", () => {
  const missing = validateMcp2026Request({
    headers: { Authorization: mkAuthHeader(mkJwt(VALID_CLAIMS)) }
  }, { nowSec: 1800000000 });
  assert.equal(missing.ok, false);
  assert.ok(missing.errors.includes("MISSING_OR_INVALID_MCP_METHOD_HEADER"));
  assert.ok(missing.errors.includes("MISSING_OR_INVALID_MCP_NAME_HEADER"));

  const traversal = validateMcp2026Request({
    headers: {
      "Mcp-Method": "resources/read",
      "Mcp-Name": "../etc/passwd",
      Authorization: mkAuthHeader(mkJwt(VALID_CLAIMS))
    }
  }, { nowSec: 1800000000 });
  assert.equal(traversal.ok, false);
  assert.ok(traversal.errors.includes("MISSING_OR_INVALID_MCP_NAME_HEADER"));
});

test("8. MCP 2026-07-28 validator rejects raw upstream token passthrough", () => {
  const viaHdr = validateMcp2026Request({
    headers: {
      "Mcp-Method": "tools/call",
      "Mcp-Name": "verify_receipt",
      "X-Upstream-Token": "raw_tok_12345",
      Authorization: mkAuthHeader(mkJwt(VALID_CLAIMS))
    }
  }, { nowSec: 1800000000 });
  assert.equal(viaHdr.ok, false);
  assert.ok(viaHdr.errors.includes("RAW_UPSTREAM_PASSTHROUGH_HEADER_X_UPSTREAM_TOKEN"));

  const viaClaim = validateMcp2026Request({
    headers: {
      "Mcp-Method": "tools/call",
      "Mcp-Name": "verify_receipt",
      Authorization: mkAuthHeader(mkJwt({ ...VALID_CLAIMS, token_use: "upstream" }))
    }
  }, { nowSec: 1800000000 });
  assert.equal(viaClaim.ok, false);
  assert.ok(viaClaim.errors.includes("RAW_UPSTREAM_TOKEN_PASSTHROUGH_REJECTED"));
});

test("9. MCP 2026-07-28 validator rejects mismatched audience and missing RFC 8693 claims", () => {
  const badAud = validateMcp2026Request({
    headers: {
      "Mcp-Method": "tools/call",
      "Mcp-Name": "verify_receipt",
      Authorization: mkAuthHeader(mkJwt({ ...VALID_CLAIMS, aud: "https://other-api.example" }))
    }
  }, { nowSec: 1800000000 });
  assert.equal(badAud.ok, false);
  assert.ok(badAud.errors.includes("TOKEN_AUDIENCE_MISMATCH"));

  const noExchange = validateMcp2026Request({
    headers: {
      "Mcp-Method": "tools/call",
      "Mcp-Name": "verify_receipt",
      Authorization: mkAuthHeader(mkJwt({ sub: "user1", aud: DEFAULT_MCP_AUDIENCE, exp: 1900000000 }))
    }
  }, { nowSec: 1800000000 });
  assert.equal(noExchange.ok, false);
  assert.ok(noExchange.errors.includes("MISSING_RFC8693_EXCHANGE_CLAIM"));
  assert.ok(noExchange.errors.includes("MISSING_RFC8693_SCOPED_CLAIM"));
});

test("10. FastAPI 0.169.0 app.mcp() auditor detects route-Depends-only auth gap", () => {
  const vulnerablePy = `
from fastapi import FastAPI, Depends
app = FastAPI()

@app.get("/private/items")
async def list_items(user = Depends(get_current_user)):
    return {"user": user}

mcp = app.mcp(name="unprotected-mcp")
`;
  const audit = auditFastApiMcpAuth(vulnerablePy, { filename: "vulnerable_app.py" });
  assert.equal(audit.fastapi_detected, true);
  assert.equal(audit.mcp_mount_count, 1);
  assert.equal(audit.route_depends_count, 1);
  assert.equal(audit.mcp_auth_protected_count, 0);
  assert.equal(audit.verdict, "GAP");
  assert.equal(audit.findings[0].code, "MCP_AUTH_DEPENDENCY_GAP");
  assert.match(audit.findings[0].message, /Depends\(get_current_user\)/);
});

test("11. FastAPI 0.169.0 app.mcp() auditor passes when explicit MCP-layer auth is attached", () => {
  const protectedKwPy = `
from fastapi import FastAPI, Depends
app = FastAPI()

@app.get("/items")
async def items(user = Depends(get_current_user)):
    return []

mcp = app.mcp(
    name="protected-mcp",
    token_verifier=verify_rfc8693_mcp_token,
    dependencies=[Depends(require_mcp_oauth)]
)
`;
  const resKw = auditFastApiMcpAuth(protectedKwPy, { filename: "protected_kw.py" });
  assert.equal(resKw.verdict, "PASS");
  assert.equal(resKw.mcp_auth_protected_count, 1);

  const protectedMwPy = `
from fastapi import FastAPI
app = FastAPI()

@app.middleware("http")
async def verify_mcp_bearer(request, call_next):
    if request.url.path.startswith("/mcp"):
        require_oauth_bearer(request)
    return await call_next(request)

mcp = app.mcp(name="mw-protected")
`;
  const resMw = auditFastApiMcpAuth(protectedMwPy, { filename: "protected_mw.py" });
  assert.equal(resMw.verdict, "PASS");
  assert.equal(resMw.asgi_middleware_protects_mcp, true);
});

test("12. FastAPI auditor flags auth=None and scans temporary directory cleanly", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mcp-audit-"));
  try {
    fs.writeFileSync(path.join(tmp, "bad_mcp.py"), `from fastapi import FastAPI\napp = FastAPI()\napp.mcp(name="x", auth=None)\n`);
    const scan = scanDirectoryForFastApiMcp(tmp);
    assert.equal(scan.files_matched, 1);
    assert.equal(scan.gap_count, 1);
    assert.equal(scan.results[0].findings[0].code, "MCP_INSECURE_AUTH_CONFIG");
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
