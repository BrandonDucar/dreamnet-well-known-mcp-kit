#!/usr/bin/env node
/**
 * Unlock #3 — DreamNet Triple Machine-Readable Discovery Bundle,
 * MCP 2026-07-28 Stateless OAuth 2.1 Boundary Validator, and
 * FastAPI 0.169.0 app.mcp() Auth-Dependency Gap Auditor.
 * Pure Node ESM | Zero third-party deps | $0.00 | Local staging only.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { types as utilTypes } from "node:util";

export const MODULE_VERSION = "1.0.0";
export const MCP_PROTOCOL_VERSION = "2026-07-28";
export const A2A_PROTOCOL_VERSION = "1.0";
export const RFC8693_TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
export const DEFAULT_MCP_AUDIENCE = "https://mcp.dreamnet.ink";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype", "toJSON"]);
const ZWC_MARK_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\p{Cf}|\p{M}/gu;
const MCP_METHOD_RE = /^[a-z][a-z0-9_]*(?:\/[a-z][a-z0-9_-]*){0,2}$/;
const MCP_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;

const SB_HOME = ["", "ho" + "me", "ub" + "untu"].join("/");
const SB_DOT = "." + "gem" + "ini";
const LEAK_RES = [
  new RegExp(SB_HOME.replace(/\//g, "\\/"), "gi"),
  new RegExp("\\" + SB_DOT, "gi"),
  /[A-Za-z]:[\\/]Users(?:[\\/][^\s"'`<>]*)?/gi,
  /(?:^|[\s"'`(])\/Users\/[A-Za-z0-9._-]+(?:\/[^\s"'`<>]*)?/gi
];
const SECRET_RES = [
  ...[["sk", "ant", "[A-Za-z0-9_-]{6,}"], ["sk", "or", "[A-Za-z0-9_-]{6,}"]].map((p) => new RegExp("\\b" + p.join("-"), "g")),
  ...["gh" + "p_[A-Za-z0-9_]{8,}", "nva" + "pi-[A-Za-z0-9_-]{8,}", "AI" + "za[0-9A-Za-z_-]{16,}"].map((p) => new RegExp("\\b" + p, "g")),
  new RegExp("\\b" + "Bea" + "rer\\s+(?!<REDACTED)[A-Za-z0-9._~+/=-]{8,}", "gi"),
  new RegExp("-----BEG" + "IN [A-Z ]*PRIV" + "ATE KEY-----", "g")
];

const mkErr = (code, msg) => Object.assign(new Error(`${code}: ${msg}`), { code });

export function assertPlainObject(raw, label = "input") {
  if (utilTypes.isProxy(raw)) throw mkErr("PROXY_REJECTED", label);
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) throw mkErr("INVALID_OBJECT", `${label} must be plain object`);
  const proto = Object.getPrototypeOf(raw);
  if (proto !== Object.prototype && proto !== null) throw mkErr("NON_PLAIN_OBJECT", label);
  if (Object.getOwnPropertySymbols(raw).length > 0) throw mkErr("SYMBOL_KEY_REJECTED", label);
  const out = {};
  for (const key of Object.getOwnPropertyNames(raw)) {
    if (FORBIDDEN_KEYS.has(key)) throw mkErr("FORBIDDEN_KEY", `${label}.${key}`);
    const d = Object.getOwnPropertyDescriptor(raw, key);
    if (!d || typeof d.get === "function" || typeof d.set === "function" || !("value" in d)) throw mkErr("ACCESSOR_REJECTED", `${label}.${key}`);
    if (utilTypes.isProxy(d.value)) throw mkErr("PROXY_VALUE_REJECTED", `${label}.${key}`);
    out[key] = d.value;
  }
  return out;
}

export function canonicalJson(v) {
  if (v === null || typeof v !== "object") {
    if (typeof v === "number" && !Number.isFinite(v)) throw mkErr("NON_FINITE_NUMBER", "non-finite");
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return "[" + v.map((x) => (x === undefined ? "null" : canonicalJson(x))).join(",") + "]";
  return "{" + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
}

export const sha256Hex = (input) => crypto.createHash("sha256").update(input).digest("hex");

const cleanText = (raw) => String(raw ?? "").replace(ZWC_MARK_RE, "").normalize("NFKC").replace(/[\x00-\x1F\x7F]/g, "").trim();

function hasLeakOrSecret(str) {
  const s = cleanText(str);
  return LEAK_RES.some((r) => { r.lastIndex = 0; return r.test(s); }) || SECRET_RES.some((r) => { r.lastIndex = 0; return r.test(s); });
}

function assertHttpsUrl(raw, label) {
  const s = cleanText(raw);
  let u;
  try { u = new URL(s); } catch { throw mkErr("INVALID_URL", `${label}: ${s}`); }
  if (u.protocol !== "https:") throw mkErr("INSECURE_URL_PROTOCOL", `${label} must be https`);
  return u.toString();
}

function assertSafeValue(val, label = "payload", depth = 0) {
  if (depth > 12) throw mkErr("MAX_DEPTH", label);
  if (val === null || typeof val === "boolean") return val;
  if (typeof val === "number") { if (!Number.isFinite(val)) throw mkErr("NON_FINITE_NUMBER", label); return val; }
  if (typeof val === "string") { if (hasLeakOrSecret(val)) throw mkErr("LAW6_LEAK_OR_SECRET_BLOCKED", label); return cleanText(val); }
  if (Array.isArray(val)) return val.map((x, i) => assertSafeValue(x, `${label}[${i}]`, depth + 1));
  if (typeof val === "object") {
    const obj = assertPlainObject(val, label), out = {};
    for (const [k, v] of Object.entries(obj)) {
      if (hasLeakOrSecret(k)) throw mkErr("LAW6_KEY_LEAK", `${label}.${k}`);
      out[cleanText(k)] = assertSafeValue(v, `${label}.${k}`, depth + 1);
    }
    return out;
  }
  throw mkErr("UNSUPPORTED_TYPE", `${label}:${typeof val}`);
}

const resolveTs = (opts) => {
  const ts = typeof opts.generated_at_utc === "string" ? opts.generated_at_utc : "2026-12-30T00:00:00Z";
  if (Number.isNaN(Date.parse(ts))) throw mkErr("INVALID_TIMESTAMP", "generated_at_utc");
  return ts;
};

// 1. TRIPLE MACHINE-READABLE DISCOVERY BUNDLE (STAGED ONLY)
export function buildMcpServerCard(rawOpts = {}) {
  const generatedAt = resolveTs(assertPlainObject(rawOpts, "mcpOpts"));
  return assertSafeValue({
    schema_version: "sep-2127.mcp-server-card.v1",
    well_known_path: "/.well-known/mcp.json",
    protocolVersion: MCP_PROTOCOL_VERSION,
    stateless: true,
    generated_at_utc: generatedAt,
    public_class: true,
    authority_granted: false,
    serverInfo: {
      name: "dreamnet-mcp-core",
      title: "DreamNet Public Verification & Telemetry MCP",
      version: "1.0.0",
      description: "Stateless read-only verification, evidence pack, and public telemetry pointer surface."
    },
    transport: { type: "streamable-http", endpoint: "https://mcp.dreamnet.ink/mcp", requiredHeaders: ["Mcp-Method", "Mcp-Name", "Mcp-Protocol-Version"] },
    authentication: {
      scheme: "oauth2.1",
      resource: DEFAULT_MCP_AUDIENCE,
      resource_metadata: "https://mcp.dreamnet.ink/.well-known/oauth-protected-resource",
      grant_types: [RFC8693_TOKEN_EXCHANGE_GRANT],
      passthrough_forbidden: true,
      scopes_supported: ["dreamnet:verify:read", "dreamnet:evidence:read", "dreamnet:catalog:read", "dreamnet:headwaters:read"]
    },
    capabilities: {
      tools: { listChanged: false, dynamic_dump_omitted: true, catalog_ref: "https://dreamnet.ink/.well-known/ai-catalog.json" },
      resources: { subscribe: false, listChanged: false, catalog_ref: "https://dreamnet.ink/.well-known/ai-catalog.json" },
      prompts: { listChanged: false }
    },
    capability_pointers: [
      { kind: "catalog", href: "https://dreamnet.ink/.well-known/ai-catalog.json" },
      { kind: "agent_card", href: "https://dreamnet.ink/.well-known/agent-card.json" },
      { kind: "verify_surface", href: "https://dreamnet.ink/verify" }
    ]
  }, "mcpCard");
}

export function buildA2aAgentCard(rawOpts = {}) {
  const generatedAt = resolveTs(assertPlainObject(rawOpts, "a2aOpts"));
  return assertSafeValue({
    schema_version: "a2a.agent-card.v1.0",
    well_known_path: "/.well-known/agent-card.json",
    a2aVersion: A2A_PROTOCOL_VERSION,
    protocolVersion: "1.0.0",
    generated_at_utc: generatedAt,
    name: "DreamNet Independent Verification & Evidence Pack Agent",
    description: "Offline-verifiable Ed25519 receipt validation, prepublish hygiene gating, and insurer evidence pack synthesis.",
    url: "https://dreamnet.ink/a2a",
    version: "1.0.0",
    public_class: true,
    authority_granted: false,
    authority_notice: {
      authority_granted: false,
      external_push_allowed: false,
      advisory_only: true,
      statement: "Produces deterministic verification evidence only; grants zero execution, legal, or publishing authority."
    },
    provider: { organization: "DreamNet", url: "https://dreamnet.ink" },
    defaultInputModes: ["application/json", "text/plain"],
    defaultOutputModes: ["application/json"],
    capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: true },
    securitySchemes: {
      oauth2_token_exchange: {
        type: "oauth2",
        description: "OAuth 2.1 with RFC 8693 token exchange; raw upstream passthrough rejected.",
        flows: {
          clientCredentials: {
            tokenUrl: "https://auth.dreamnet.ink/oauth/token",
            scopes: { "dreamnet:verify:read": "Verify Ed25519 receipts & Merkle proofs", "dreamnet:evidence:read": "Read public insurer evidence packs" }
          }
        }
      },
      public_read_bearer: { type: "http", scheme: "bearer", bearerFormat: "JWT" }
    },
    security: [{ oauth2_token_exchange: ["dreamnet:verify:read", "dreamnet:evidence:read"] }],
    skills: [
      { id: "verify-ed25519-receipt", name: "Verify Ed25519 Receipt", description: "Verify canonical SHA-256 + Ed25519 signatures on DreamNet artifacts.", tags: ["verification", "ed25519", "merkle"], inputModes: ["application/json"], outputModes: ["application/json"] },
      { id: "build-insurer-evidence-pack", name: "Build Insurer Evidence Pack", description: "Assemble Law-6 scrubbed audit receipts for insurer review.", tags: ["evidence-pack", "audit", "law6"], inputModes: ["application/json"], outputModes: ["application/json"] },
      { id: "audit-mcp-auth-boundary", name: "Audit MCP Auth Boundary", description: "Inspect MCP 2026-07-28 headers, RFC 8693 scope, and FastAPI app.mcp() coverage.", tags: ["mcp", "oauth2.1", "security"], inputModes: ["application/json", "text/plain"], outputModes: ["application/json"] }
    ]
  }, "agentCard");
}

export function buildAiCatalog(rawOpts = {}) {
  const generatedAt = resolveTs(assertPlainObject(rawOpts, "catalogOpts"));
  return assertSafeValue({
    schema_version: "dreamnet.ai-catalog.v1",
    well_known_path: "/.well-known/ai-catalog.json",
    generated_at_utc: generatedAt,
    site: "https://dreamnet.ink",
    public_class: true,
    authority_granted: false,
    protocols: {
      mcp: { well_known: "https://mcp.dreamnet.ink/.well-known/mcp.json", protocol_version: MCP_PROTOCOL_VERSION, stateless: true },
      a2a: { well_known: "https://dreamnet.ink/.well-known/agent-card.json", protocol_version: A2A_PROTOCOL_VERSION, authority_granted: false }
    },
    oss_packages: [
      { id: "wire3", name: "wire3", role: "Deterministic agent wire framing & Ed25519 envelope verifier", runtime: "node-esm", zero_deps: true, url: "https://dreamnet.ink/oss/wire3" },
      { id: "dogfood-gate", name: "dogfood-gate", role: "Pre-publish hygiene, secret/leak scanner, and governance fence", runtime: "node-esm", zero_deps: true, url: "https://dreamnet.ink/oss/dogfood-gate" },
      { id: "skillclaw-feeder", name: "skillclaw-feeder", role: "Honest capture-at-source SkillClaw v2.2 session exporter", runtime: "node-esm", zero_deps: true, url: "https://dreamnet.ink/oss/skillclaw-feeder" },
      { id: "insurer-evidence-pack", name: "insurer-evidence-pack", role: "Deterministic offline evidence bundle and receipt packager", runtime: "node-esm", zero_deps: true, url: "https://dreamnet.ink/oss/insurer-evidence-pack" }
    ],
    feeds: [
      { id: "gods-eye-tv-headwaters", name: "God's Eye TV V4.4-HEADWATERS", public_class: true, cost_usd_month: 0, stream_url: "https://dreamnet.ink/gods-eye/broadcast", json_url: "https://dreamnet.ink/api/headwaters/latest.json", verify_url: "https://dreamnet.ink/verify" }
    ]
  }, "aiCatalog");
}

export function buildWellKnownDiscoveryBundle(rawOpts = {}) {
  const opts = assertPlainObject(rawOpts, "bundleOpts");
  const bundle = {
    schema_version: "dreamnet.well-known-discovery-bundle.v1",
    staged_only: true,
    live_deploy: false,
    files: {
      "/.well-known/mcp.json": buildMcpServerCard(opts),
      "/.well-known/agent-card.json": buildA2aAgentCard(opts),
      "/.well-known/ai-catalog.json": buildAiCatalog(opts)
    }
  };
  return { ...bundle, bundle_sha256: sha256Hex(canonicalJson(bundle)) };
}

export function validateMcpServerCard(rawCard) {
  const card = assertPlainObject(rawCard, "mcpCard"), errors = [];
  if (card.protocolVersion !== MCP_PROTOCOL_VERSION) errors.push("INVALID_MCP_PROTOCOL_VERSION");
  if (card.stateless !== true) errors.push("MCP_MUST_BE_STATELESS");
  if (card.authority_granted !== false) errors.push("AUTHORITY_GRANTED_MUST_BE_FALSE");
  if (card.public_class !== true) errors.push("PUBLIC_CLASS_REQUIRED");
  if (!card.serverInfo?.name) errors.push("MISSING_SERVER_INFO_NAME");
  if ("tools" in card || Array.isArray(card.capabilities?.tools?.items) || Array.isArray(card.capabilities?.tools?.list)) errors.push("DYNAMIC_TOOL_DUMP_BLOAT_FORBIDDEN");
  if (card.authentication?.scheme !== "oauth2.1" || card.authentication?.passthrough_forbidden !== true) errors.push("OAUTH21_NON_PASSTHROUGH_REQUIRED");
  try {
    assertHttpsUrl(card.transport?.endpoint, "transport.endpoint");
    assertHttpsUrl(card.authentication?.resource_metadata, "authentication.resource_metadata");
  } catch (e) { errors.push(e.code || "INVALID_URL"); }
  if (!Array.isArray(card.capability_pointers) || card.capability_pointers.length === 0) errors.push("MISSING_CAPABILITY_POINTERS");
  assertSafeValue(card, "mcpCard");
  return { ok: errors.length === 0, errors };
}

export function validateA2aAgentCard(rawCard) {
  const card = assertPlainObject(rawCard, "agentCard"), errors = [];
  if (String(card.a2aVersion ?? "") !== A2A_PROTOCOL_VERSION) errors.push("INVALID_A2A_VERSION");
  if (card.authority_granted !== false || card.authority_notice?.authority_granted !== false) errors.push("AUTHORITY_GRANTED_MUST_BE_FALSE");
  if (!Array.isArray(card.defaultInputModes) || !card.defaultInputModes.length) errors.push("MISSING_INPUT_MODES");
  if (!Array.isArray(card.defaultOutputModes) || !card.defaultOutputModes.length) errors.push("MISSING_OUTPUT_MODES");
  if (!card.securitySchemes || typeof card.securitySchemes !== "object" || !Object.keys(card.securitySchemes).length) errors.push("MISSING_SECURITY_SCHEMES");
  if (!Array.isArray(card.skills) || !card.skills.length) errors.push("MISSING_A2A_SKILLS");
  try { assertHttpsUrl(card.url, "agentCard.url"); } catch (e) { errors.push(e.code || "INVALID_URL"); }
  assertSafeValue(card, "agentCard");
  return { ok: errors.length === 0, errors };
}

export function validateAiCatalog(rawCatalog) {
  const cat = assertPlainObject(rawCatalog, "aiCatalog"), errors = [];
  if (cat.public_class !== true || cat.authority_granted !== false) errors.push("LAW6_PUBLIC_NO_AUTHORITY_REQUIRED");
  const pkgIds = new Set((Array.isArray(cat.oss_packages) ? cat.oss_packages : []).map((p) => p?.id || p?.name));
  for (const id of ["wire3", "dogfood-gate", "skillclaw-feeder", "insurer-evidence-pack"]) {
    if (!pkgIds.has(id)) errors.push(`MISSING_OSS_PACKAGE_${id.toUpperCase()}`);
  }
  if (!Array.isArray(cat.feeds) || !cat.feeds.some((f) => f?.id === "gods-eye-tv-headwaters" && f?.public_class === true)) errors.push("MISSING_GODS_EYE_TV_FEED");
  try {
    assertHttpsUrl(cat.protocols?.mcp?.well_known, "protocols.mcp.well_known");
    assertHttpsUrl(cat.protocols?.a2a?.well_known, "protocols.a2a.well_known");
  } catch (e) { errors.push(e.code || "INVALID_URL"); }
  assertSafeValue(cat, "aiCatalog");
  return { ok: errors.length === 0, errors };
}

export function validateWellKnownDiscoveryBundle(rawBundle) {
  const bundle = assertPlainObject(rawBundle, "bundle"), files = assertPlainObject(bundle.files, "bundle.files");
  const mcp = validateMcpServerCard(files["/.well-known/mcp.json"]);
  const a2a = validateA2aAgentCard(files["/.well-known/agent-card.json"]);
  const cat = validateAiCatalog(files["/.well-known/ai-catalog.json"]);
  const errors = [...mcp.errors.map((e) => `mcp:${e}`), ...a2a.errors.map((e) => `a2a:${e}`), ...cat.errors.map((e) => `catalog:${e}`)];
  if (bundle.staged_only !== true || bundle.live_deploy !== false) errors.push("STAGED_ONLY_REQUIRED");
  const { bundle_sha256: declared, ...rest } = bundle;
  if (declared && declared !== sha256Hex(canonicalJson(rest))) errors.push("BUNDLE_SHA256_MISMATCH");
  return { ok: errors.length === 0, errors, checks: { mcp, a2a, ai_catalog: cat } };
}

// 2. MCP 2026-07-28 STATELESS HEADER & OAUTH 2.1 BOUNDARY VALIDATOR
function normalizeHeaders(input) {
  const out = Object.create(null);
  if (!input) return out;
  if (typeof input.entries === "function") { for (const [k, v] of input.entries()) out[String(k).toLowerCase()] = String(v); return out; }
  for (const [k, v] of Object.entries(assertPlainObject(input, "headers"))) {
    if (v !== undefined && v !== null) out[String(k).toLowerCase()] = Array.isArray(v) ? v.join(",") : String(v);
  }
  return out;
}

function decodeJwtPayload(token) {
  const parts = String(token).split(".");
  if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]+$/.test(p))) return null;
  try {
    const parsed = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch { return null; }
}

const PASSTHROUGH_HEADERS = ["x-upstream-token", "x-forwarded-access-token", "x-original-authorization", "x-raw-oauth-token"];

export function validateMcp2026Request(requestOrHeaders, rawOpts = {}) {
  const opts = assertPlainObject(rawOpts, "mcpReqOpts");
  const reqObj = requestOrHeaders && typeof requestOrHeaders === "object" && "headers" in requestOrHeaders ? requestOrHeaders : { headers: requestOrHeaders };
  const headers = normalizeHeaders(reqObj.headers), errors = [];

  const protoVer = cleanText(headers["mcp-protocol-version"] ?? "");
  if (protoVer && protoVer !== MCP_PROTOCOL_VERSION) errors.push("MCP_PROTOCOL_VERSION_MISMATCH");

  const mcpMethod = cleanText(headers["mcp-method"] ?? ""), mcpName = cleanText(headers["mcp-name"] ?? "");
  if (!mcpMethod || !MCP_METHOD_RE.test(mcpMethod)) errors.push("MISSING_OR_INVALID_MCP_METHOD_HEADER");
  if (!mcpName || !MCP_NAME_RE.test(mcpName) || mcpName.includes("..")) errors.push("MISSING_OR_INVALID_MCP_NAME_HEADER");
  if (Array.isArray(opts.allowedMethods) && mcpMethod && !opts.allowedMethods.includes(mcpMethod)) errors.push("MCP_METHOD_NOT_ALLOWED");

  for (const h of PASSTHROUGH_HEADERS) if (headers[h]) errors.push(`RAW_UPSTREAM_PASSTHROUGH_HEADER_${h.toUpperCase().replace(/-/g, "_")}`);
  if (reqObj.url && /[?&](access_token|token)=/i.test(String(reqObj.url))) errors.push("QUERY_STRING_TOKEN_FORBIDDEN");

  const authMatch = /^Bearer\s+(\S+)$/i.exec(cleanText(headers["authorization"] ?? ""));
  if (!authMatch) errors.push("MISSING_OR_INVALID_BEARER_AUTH");
  const claims = opts.tokenClaims !== undefined ? assertPlainObject(opts.tokenClaims, "tokenClaims") : (authMatch ? decodeJwtPayload(authMatch[1]) : null);

  let scopes = [];
  if (!claims) {
    errors.push("MISSING_OR_UNPARSEABLE_TOKEN_CLAIMS");
  } else {
    if (claims.passthrough === true || claims.upstream_raw_token || claims.raw_upstream_token || claims.token_use === "upstream") errors.push("RAW_UPSTREAM_TOKEN_PASSTHROUGH_REJECTED");
    if (claims.upstream_iss && claims.iss && claims.upstream_iss === claims.iss) errors.push("UNEXCHANGED_UPSTREAM_ISSUER_REJECTED");
    const expectedAud = opts.expectedAudience ?? DEFAULT_MCP_AUDIENCE;
    const audList = Array.isArray(claims.aud) ? claims.aud : typeof claims.aud === "string" ? [claims.aud] : [];
    if (!audList.length || audList.includes("*") || !audList.includes(expectedAud)) errors.push("TOKEN_AUDIENCE_MISMATCH");

    const hasActor = Boolean(claims.act && typeof claims.act === "object" && typeof claims.act.sub === "string" && claims.act.sub.trim());
    const hasGrant = claims.grant_type === RFC8693_TOKEN_EXCHANGE_GRANT || claims.rfc8693_exchanged === true;
    if (!hasActor && !hasGrant) errors.push("MISSING_RFC8693_EXCHANGE_CLAIM");

    scopes = Array.isArray(claims.scp) ? claims.scp.map(cleanText).filter(Boolean) : typeof claims.scope === "string" ? claims.scope.split(/\s+/).map(cleanText).filter(Boolean) : [];
    if (!scopes.length) errors.push("MISSING_RFC8693_SCOPED_CLAIM");
    for (const rs of (Array.isArray(opts.requiredScopes) ? opts.requiredScopes : [])) {
      if (!scopes.includes(rs)) errors.push(`MISSING_REQUIRED_SCOPE_${rs}`);
    }
    const nowSec = typeof opts.nowSec === "number" ? opts.nowSec : Math.floor(Date.now() / 1000);
    if (typeof claims.exp === "number" && claims.exp <= nowSec) errors.push("TOKEN_EXPIRED");
    if (typeof claims.nbf === "number" && claims.nbf > nowSec + 60) errors.push("TOKEN_NOT_YET_VALID");
  }

  return {
    ok: errors.length === 0,
    code: errors.length === 0 ? "OK" : errors[0],
    errors,
    protocol_version: protoVer || MCP_PROTOCOL_VERSION,
    mcp_method: mcpMethod || null,
    mcp_name: mcpName || null,
    audience: opts.expectedAudience ?? DEFAULT_MCP_AUDIENCE,
    scopes,
    actor: claims?.act?.sub ?? null
  };
}

// 3. FASTAPI 0.169.0 app.mcp() AUTH-DEPENDENCY GAP AUDITOR
function stripPyComments(line) {
  let inS = false, inD = false, esc = false;
  for (let i = 0; i < line.length; i += 1) {
    const c = line[i];
    if (esc) { esc = false; continue; }
    if (c === "\\") { esc = true; continue; }
    if (c === "'" && !inD) inS = !inS;
    else if (c === '"' && !inS) inD = !inD;
    else if (c === "#" && !inS && !inD) return line.slice(0, i);
  }
  return line;
}

function collectCallBlock(lines, startIdx) {
  let buf = "", depth = 0, opened = false;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + 40); i += 1) {
    const seg = stripPyComments(lines[i]);
    buf += (i > startIdx ? "\n" : "") + seg;
    for (const ch of seg) { if (ch === "(") { depth += 1; opened = true; } else if (ch === ")") depth -= 1; }
    if (opened && depth <= 0) return { block: buf, endIdx: i };
  }
  return { block: buf, endIdx: startIdx };
}

const MCP_CALL_RE = /\b([A-Za-z_][A-Za-z0-9_]*)\.mcp\s*\(|\bFastMCP\s*\(|\b([A-Za-z_][A-Za-z0-9_]*)\.mount\s*\(\s*["'][^"']*mcp/i;
const FASTAPI_INIT_RE = /\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*FastAPI\s*\(/;
const ROUTE_DEC_RE = /@[A-Za-z_][A-Za-z0-9_]*\.(get|post|put|patch|delete|api_route|websocket)\s*\(/i;
const DEPENDS_RE = /\b(?:Depends|Security)\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)/g;
const EXPLICIT_MCP_AUTH_KW_RE = /\b(auth|auth_middleware|token_verifier|oauth_provider|verifier)\s*=\s*(?!None\b|False\b)([A-Za-z_][A-Za-z0-9_.(]*)/;
const NONEMPTY_DEPS_RE = /\bdependencies\s*=\s*\[\s*(?:Depends|Security)\s*\(/;
const INSECURE_MCP_FLAG_RE = /\b(?:auth\s*=\s*None|allow_anonymous\s*=\s*True|verify_token\s*=\s*False)\b/;
const ASGI_MW_RE = /@(?:[A-Za-z_][A-Za-z0-9_]*)\.middleware\s*\(\s*["']http["']\s*\)|\badd_middleware\s*\(/;

export function auditFastApiMcpAuth(sourceCode, rawOpts = {}) {
  if (typeof sourceCode !== "string") throw mkErr("INVALID_SOURCE_CODE", "sourceCode must be string");
  const opts = assertPlainObject(rawOpts, "auditOpts");
  const filename = typeof opts.filename === "string" ? cleanText(opts.filename) : "<inline.py>";
  const lines = sourceCode.split(/\r?\n/);

  const fastapiApps = new Set(), mcpMounts = [], routeDepends = [], asgiMiddlewares = [];
  let appLevelDepends = false, passthroughRisk = false;

  for (let i = 0; i < lines.length; i += 1) {
    const clean = stripPyComments(lines[i]);
    if (!clean.trim()) continue;
    const fa = FASTAPI_INIT_RE.exec(clean);
    if (fa) { fastapiApps.add(fa[1]); if (NONEMPTY_DEPS_RE.test(collectCallBlock(lines, i).block)) appLevelDepends = true; }
    if (ASGI_MW_RE.test(clean)) {
      const slice = lines.slice(i, Math.min(lines.length, i + 20)).map(stripPyComments).join("\n");
      asgiMiddlewares.push({ line: i + 1, protects_mcp: /mcp/i.test(slice) && /(?:authorization|bearer|verify|oauth|token|auth)/i.test(slice) });
    }
    if (/x-upstream-token|x-forwarded-access-token/i.test(clean)) passthroughRisk = true;
    if (ROUTE_DEC_RE.test(clean)) {
      const win = lines.slice(i, Math.min(lines.length, i + 12)).map(stripPyComments).join("\n");
      DEPENDS_RE.lastIndex = 0;
      for (let dm; (dm = DEPENDS_RE.exec(win)) !== null;) routeDepends.push({ line: i + 1, dependency: dm[1] });
    }
    if (MCP_CALL_RE.test(clean)) {
      const { block, endIdx } = collectCallBlock(lines, i);
      mcpMounts.push({
        line: i + 1,
        end_line: endIdx + 1,
        kind: /\.mcp\s*\(/.test(clean) ? "app.mcp()" : /FastMCP\s*\(/.test(clean) ? "FastMCP()" : "app.mount(mcp)",
        has_explicit_kw_auth: EXPLICIT_MCP_AUTH_KW_RE.test(block),
        has_explicit_depends: NONEMPTY_DEPS_RE.test(block),
        has_insecure_flag: INSECURE_MCP_FLAG_RE.test(block)
      });
    }
  }

  const hasProtectingAsgiMw = asgiMiddlewares.some((m) => m.protects_mcp), findings = [];
  let protectedCount = 0;

  for (const m of mcpMounts) {
    if (m.has_insecure_flag) {
      findings.push({ code: "MCP_INSECURE_AUTH_CONFIG", severity: "BLOCK", line: m.line, kind: m.kind, message: `${m.kind} disables MCP auth explicitly` });
    } else if (m.has_explicit_kw_auth || m.has_explicit_depends || hasProtectingAsgiMw) {
      protectedCount += 1;
    } else {
      const note = routeDepends.length > 0
        ? `Routes rely on FastAPI Depends(${[...new Set(routeDepends.map((d) => d.dependency))].join(", ")}), which does NOT cover ${m.kind}.`
        : appLevelDepends ? "FastAPI(dependencies=...) does not guarantee ASGI sub-mount MCP auth." : "No explicit MCP-layer auth middleware or token verifier configured.";
      findings.push({ code: "MCP_AUTH_DEPENDENCY_GAP", severity: "BLOCK", line: m.line, kind: m.kind, message: `${m.kind} lacks explicit MCP-layer auth middleware/verifier. ${note}` });
    }
  }
  if (passthroughRisk) findings.push({ code: "MCP_UPSTREAM_TOKEN_PASSTHROUGH_RISK", severity: "WARN", line: 1, message: "Source references raw upstream token forwarding header." });

  return {
    filename,
    fastapi_detected: fastapiApps.size > 0 || routeDepends.length > 0 || /\bfastapi\b/i.test(sourceCode),
    mcp_mount_count: mcpMounts.length,
    mcp_mounts: mcpMounts,
    route_depends_count: routeDepends.length,
    mcp_auth_protected_count: protectedCount,
    asgi_middleware_protects_mcp: hasProtectingAsgiMw,
    findings,
    verdict: findings.some((f) => f.severity === "BLOCK") ? "GAP" : "PASS"
  };
}

export function scanDirectoryForFastApiMcp(rootDir, rawOpts = {}) {
  const opts = assertPlainObject(rawOpts, "scanOpts");
  const maxDepth = typeof opts.maxDepth === "number" ? opts.maxDepth : 6;
  const ignoreDirs = new Set([".git", "node_modules", ".venv", "venv", ".cache", "__pycache__", ".npm", ".local", ".antigravity-server", ".gnupg", ".config"]);
  const scanned = [];
  const walk = (dir, depth) => {
    if (depth > maxDepth) return;
    let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of ents.sort((a, b) => a.name.localeCompare(b.name))) {
      if (ignoreDirs.has(ent.name)) continue;
      const abs = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(abs, depth + 1);
      else if (ent.isFile() && ent.name.endsWith(".py")) {
        const src = fs.readFileSync(abs, "utf8");
        if (/\b(?:fastapi|FastMCP|\.mcp\s*\()/i.test(src)) scanned.push(auditFastApiMcpAuth(src, { filename: path.relative(rootDir, abs) || ent.name }));
      }
    }
  };
  walk(path.resolve(rootDir), 0);
  return { files_matched: scanned.length, gap_count: scanned.filter((r) => r.verdict === "GAP").length, results: scanned };
}
