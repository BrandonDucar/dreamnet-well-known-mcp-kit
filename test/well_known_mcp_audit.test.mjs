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
  canonicalJson,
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

test("13. SSRF & secondary URL validation blocks loopback, IMDS, RFC1918, ::1, and non-https pointers", () => {
  for (const badUrl of [
    "https://127.0.0.1:8443/mcp",
    "https://localhost/mcp",
    "https://169.254.169.254/latest/meta-data/",
    "https://[::1]/mcp",
    "https://10.0.0.1/mcp",
    "https://192.168.1.5/mcp",
    "https://user:pass@dreamnet.ink/mcp"
  ]) {
    const c = buildMcpServerCard();
    c.transport.endpoint = badUrl;
    assert.equal(validateMcpServerCard(c).ok, false, `Should reject ${badUrl}`);
  }
  const ptrCard = buildMcpServerCard();
  ptrCard.capability_pointers = [{ kind: "bad", href: "http://127.0.0.1:9000/internal" }];
  assert.equal(validateMcpServerCard(ptrCard).ok, false);

  const cat = buildAiCatalog();
  cat.feeds[0].stream_url = "http://169.254.169.254/latest/meta-data/";
  assert.equal(validateAiCatalog(cat).ok, false);

  const a2a = buildA2aAgentCard();
  a2a.securitySchemes.oauth2_token_exchange.flows.clientCredentials.tokenUrl = "http://127.0.0.1/token";
  assert.equal(validateA2aAgentCard(a2a).ok, false);
});

test("14. Rejects missing exp, nowSec=NaN, __proto__ in JWT, Proxy/getter traps, BigInt, and 16x URL-encoded leaks", () => {
  const noExp = { ...VALID_CLAIMS };
  delete noExp.exp;
  const rNoExp = validateMcp2026Request({
    headers: { "Mcp-Method": "tools/call", "Mcp-Name": "verify", Authorization: mkAuthHeader(mkJwt(noExp)) }
  }, { nowSec: 1800000000 });
  assert.equal(rNoExp.ok, false);
  assert.ok(rNoExp.errors.includes("MISSING_OR_INVALID_TOKEN_EXP"));

  assert.throws(() => validateMcp2026Request({
    headers: { "Mcp-Method": "tools/call", "Mcp-Name": "verify", Authorization: mkAuthHeader(mkJwt({ ...VALID_CLAIMS, exp: 1 })) }
  }, { nowSec: Number.NaN }), /INVALID_NOW_SEC|NON_FINITE_NUMBER/);
  assert.throws(() => validateMcp2026Request({
    headers: { "Mcp-Method": "tools/call", "Mcp-Name": "verify", Authorization: mkAuthHeader(mkJwt({ ...VALID_CLAIMS, exp: 1 })) }
  }, { nowSec: -1 }), /INVALID_NOW_SEC/);

  const protoJwt = (() => {
    const h = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
    const p = Buffer.from('{"__proto__":{"polluted":true},"iss":"https://auth.dreamnet.ink","sub":"u","aud":"https://mcp.dreamnet.ink","grant_type":"urn:ietf:params:oauth:grant-type:token-exchange","scope":"dreamnet:verify:read","exp":1900000000}').toString("base64url");
    return `${h}.${p}.sig`;
  })();
  assert.throws(() => validateMcp2026Request({
    headers: { "Mcp-Method": "tools/call", "Mcp-Name": "verify", Authorization: mkAuthHeader(protoJwt) }
  }, { nowSec: 1800000000 }), /FORBIDDEN_KEY/);

  let trapped = false;
  const card = buildMcpServerCard();
  Object.defineProperty(card, "capabilities", {
    enumerable: true,
    value: { get tools() { trapped = true; return { listChanged: false }; } }
  });
  assert.throws(() => validateMcpServerCard(card), /ACCESSOR_REJECTED/);
  assert.equal(trapped, false);

  const reqProxy = new Proxy({ headers: {} }, { get(t, p) { trapped = true; return t[p]; } });
  assert.throws(() => validateMcp2026Request(reqProxy), /PROXY_REJECTED/);
  assert.equal(trapped, false);

  const bundle = buildWellKnownDiscoveryBundle();
  bundle.extra = 1n;
  assert.throws(() => validateWellKnownDiscoveryBundle(bundle), /UNSUPPORTED_TYPE/);
  assert.throws(() => canonicalJson({ x: 1n }), /UNSUPPORTED_JSON_TYPE/);

  const synHome = ["", "ho" + "me", "ub" + "untu", "." + "gem" + "ini"].join("/");
  let enc16 = synHome;
  for (let r = 0; r < 16; r += 1) {
    enc16 = enc16.replace(/./g, (ch) => (r === 0 ? "%" + ch.charCodeAt(0).toString(16).padStart(2, "0") : ch === "%" ? "%25" : ch));
  }
  const leakCard = buildMcpServerCard();
  leakCard.serverInfo.description = enc16;
  assert.throws(() => validateMcpServerCard(leakCard), /LAW6_LEAK_OR_SECRET_BLOCKED/);
  assert.throws(() => auditFastApiMcpAuth("from fastapi import FastAPI\napp = FastAPI()\napp.mcp()\n", { filename: `${synHome}/app.py` }), /LAW6_LEAK_OR_SECRET_BLOCKED/);
});

test("15. FastAPI auditor blocks CORSMiddleware bypass, wildcard CORS+creds, and NaN maxDepth", () => {
  const corsBypass = `
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://mcp.example.com"],
    allow_headers=["Authorization"]
)
mcp = app.mcp(name="unprotected")
`;
  const r1 = auditFastApiMcpAuth(corsBypass, { filename: "cors_bypass.py" });
  assert.equal(r1.verdict, "GAP");
  assert.equal(r1.asgi_middleware_protects_mcp, false);

  const wildcardCors = `
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
app.mcp(name="protected", token_verifier=verify_tok)
`;
  const r2 = auditFastApiMcpAuth(wildcardCors, { filename: "wildcard_cors.py" });
  assert.equal(r2.verdict, "GAP");
  assert.ok(r2.findings.some((f) => f.code === "MCP_INSECURE_CORS_CONFIG"));

  assert.throws(() => scanDirectoryForFastApiMcp(os.tmpdir(), { maxDepth: Number.NaN }), /INVALID_MAX_DEPTH|NON_FINITE_NUMBER/);
  assert.throws(() => scanDirectoryForFastApiMcp(os.tmpdir(), { maxDepth: -1 }), /INVALID_MAX_DEPTH/);
  assert.throws(() => scanDirectoryForFastApiMcp(os.tmpdir(), { maxDepth: 1.5 }), /INVALID_MAX_DEPTH/);
});
