#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brandon Ducar (Sole Proprietor)
/**
 * DreamNet Discovery Bundle, MCP 2026-07-28 OAuth 2.1 Validator, FastAPI app.mcp() Auditor.
 * Pure Node ESM | Zero deps | $0.00 | Local staging only.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { types as utilTypes } from "node:util";

export const MODULE_VERSION = "1.0.1";
export const MCP_PROTOCOL_VERSION = "2026-07-28";
export const A2A_PROTOCOL_VERSION = "1.0";
export const RFC8693_TOKEN_EXCHANGE_GRANT = "urn:ietf:params:oauth:grant-type:token-exchange";
export const DEFAULT_MCP_AUDIENCE = "https://mcp.dreamnet.ink";
export const MAX_URL_DECODE_ROUNDS = 16;
export const MAX_SCAN_DEPTH = 64;

const FORBIDDEN = new Set(["__proto__", "constructor", "prototype", "toJSON"]);
const ZWC_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]|\p{Cf}|\p{M}/gu;
const NON_ASC = /[^\x00-\x7f]/, PCT_RE = /%[0-9A-Fa-f]{2}/, PCT25_RE = /%25[0-9A-Fa-f]{2}/i, CTRL_RE = /[\x00-\x1F\x7F]/;
const MCP_METH_RE = /^[a-z][a-z0-9_]*(?:\/[a-z][a-z0-9_-]*){0,2}$/, MCP_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;

const SB_HOME = ["", "ho" + "me", "ub" + "untu"].join("/"), SB_DOT = "." + "gem" + "ini";
const LEAK_RES = [
  new RegExp(SB_HOME.replace(/\//g, "\\/"), "i"), new RegExp("\\" + SB_DOT, "i"),
  /[A-Za-z]:[\\/]Users(?:[\\/]|$)/i, /(?:^|[\s"'`(])\/Users\/[A-Za-z0-9._-]+/i,
  /\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/
];
const SECRET_RES = [
  ...[["sk", "ant", "[A-Za-z0-9_-]{6,}"], ["sk", "or", "[A-Za-z0-9_-]{6,}"], ["sk", "live", "[A-Za-z0-9_-]{6,}"]].map((p) => new RegExp("\\b" + p.join("[-_]"), "gi")),
  ...["gh" + "p_[A-Za-z0-9_]{8,}", "nv" + "api-[A-Za-z0-9_-]{8,}", "AI" + "za[0-9A-Za-z_-]{16,}"].map((p) => new RegExp("\\b" + p, "gi")),
  new RegExp("\\b" + "Bea" + "rer\\s+(?!<REDACTED|<SCRUBBED|\\[SCRUBBED|\\[REDACTED)[A-Za-z0-9._~+/=-]{8,}", "gi"),
  new RegExp("-----BEG" + "IN [A-Z ]*PRI" + "VATE KEY-----", "gi")
];
const ENV_RE = /\b([A-Z0-9_]*API_KEY|[A-Z0-9_]*SECRET_KEY|[A-Z0-9_]*ACCESS_TOKEN)\s*([:=])\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|`([^`\r\n]+)`|([^\s,;}\])"'`\r\n]+))/gi;
const SAFE_V = new Set("false true unset absent missing null none n/a na redacted scrubbed placeholder 0 1".split(" "));
const CONF = { "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0131": "i", "\u0261": "g", "\u2010": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-", "\u2044": "/", "\u2215": "/", "\u2024": ".", "\u3002": "." };
const foldConf = (s) => (NON_ASC.test(s) ? s.replace(/[\u0131\u0261\u0430\u0435\u043e\u0440\u0441\u0443\u0445\u0456\u2010\u2013\u2014\u2024\u2044\u2212\u2215\u3002]/g, (c) => CONF[c] || c) : s);
const foldDec = (s) => (NON_ASC.test(s) ? s.replace(ZWC_RE, "").normalize("NFKC") : s);
const mkErr = (code, msg) => Object.assign(new Error(`${code}: ${msg}`), { code });
const cleanText = (r) => String(r ?? "").replace(ZWC_RE, "").normalize("NFKC").replace(/[\x00-\x1F\x7F]/g, "").trim();
export function assertPlainObject(raw, l = "input") {
  if (utilTypes.isProxy(raw)) throw mkErr("PROXY_REJECTED", l);
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) throw mkErr("INVALID_OBJECT", l);
  const p = Object.getPrototypeOf(raw);
  if (p !== Object.prototype && p !== null) throw mkErr("NON_PLAIN_OBJECT", l);
  if (Object.getOwnPropertySymbols(raw).length > 0) throw mkErr("SYMBOL_KEY_REJECTED", l);
  if (p) { const td = Object.getOwnPropertyDescriptor(p, "toJSON"); if (td && (td.get || td.set || typeof td.value === "function")) throw mkErr("TOJSON_FORBIDDEN", l); }
  const out = {};
  for (const k of Object.getOwnPropertyNames(raw)) {
    if (FORBIDDEN.has(k)) throw mkErr("FORBIDDEN_KEY", `${l}.${k}`);
    const d = Object.getOwnPropertyDescriptor(raw, k);
    if (!d || d.get || d.set || !("value" in d)) throw mkErr("ACCESSOR_REJECTED", `${l}.${k}`);
    if (utilTypes.isProxy(d.value)) throw mkErr("PROXY_VALUE_REJECTED", `${l}.${k}`);
    out[k] = d.value;
  }
  return out;
}
export function canonicalJson(v) {
  if (v === null) return "null";
  if (typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") { if (!Number.isFinite(v)) throw mkErr("NON_FINITE_NUMBER", "inf"); return JSON.stringify(Object.is(v, -0) ? 0 : v); }
  if (typeof v !== "object") throw mkErr("UNSUPPORTED_JSON_TYPE", typeof v);
  if (utilTypes.isProxy(v)) throw mkErr("PROXY_REJECTED", "canonicalJson");
  if (Array.isArray(v)) return "[" + v.map((x) => (x === undefined ? "null" : canonicalJson(x))).join(",") + "]";
  return "{" + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
}

export const sha256Hex = (input) => crypto.createHash("sha256").update(input).digest("hex");

const decOnce = (s) => s.replace(/%[0-9A-Fa-f]{2}/g, (m) => { const c = Number.parseInt(m.slice(1), 16); return c <= 0x7f ? String.fromCharCode(c) : m; }).replace(/(?:%[89A-Fa-f][0-9A-Fa-f])+/g, (q) => { try { return decodeURIComponent(q); } catch { return q; } });

function hasLeakOrSecret(str, allowBearer = false) {
  const s = String(str ?? ""), dec = [s];
  if (PCT_RE.test(s) || (NON_ASC.test(s) && (s.includes("%") || s.includes("\uff05")))) {
    let cur = s;
    for (let i = 0; i < MAX_URL_DECODE_ROUNDS; i += 1) { const c = foldDec(cur), n = decOnce(c); if (n === c) { if (c !== cur) dec.push(c); break; } dec.push(n); cur = n; }
    const last = foldDec(dec[dec.length - 1]);
    if (dec.length > MAX_URL_DECODE_ROUNDS && (PCT25_RE.test(last) || decOnce(last) !== last)) return true;
  }
  const seen = new Set();
  for (const d of dec) for (const b of [d, d.replace(ZWC_RE, "")]) for (const f of NON_ASC.test(b) ? [b, b.normalize("NFKC"), foldConf(b.normalize("NFKC"))] : [b]) {
    seen.add(f); if (CTRL_RE.test(f)) { seen.add(f.replace(/[\x00-\x1F\x7F]/g, " ")); seen.add(f.replace(/[\x00-\x1F\x7F]/g, "")); }
  }
  for (const v of seen) {
    if (LEAK_RES.some((r) => ((r.lastIndex = 0), r.test(v)))) return true;
    for (let i = 0; i < SECRET_RES.length; i += 1) if (!(allowBearer && i === 6) && ((SECRET_RES[i].lastIndex = 0), SECRET_RES[i].test(v))) return true;
    ENV_RE.lastIndex = 0;
    for (let m; (m = ENV_RE.exec(v)) !== null;) { const val = (m[3] ?? m[4] ?? m[5] ?? m[6] ?? "").trim(); if (val && !(val[0] === "<" && val.endsWith(">")) && !(val[0] === "[" && val.endsWith("]")) && !SAFE_V.has(val.toLowerCase())) return true; }
  }
  return false;
}

const badV4 = (a, b, c) => a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113);

function isBlockedIp(h) {
  const t = net.isIP(h);
  if (t === 4) return badV4(...h.split(".").map(Number));
  if (t === 6) {
    const x = h.toLowerCase();
    if (x === "::" || x === "::1" || /^(?:fc|fd|ff|fe[89ab]|64:ff9b::|100::|2001:db8:)/.test(x)) return true;
    const m = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(x);
    if (m) { const hi = Number.parseInt(m[1], 16), lo = Number.parseInt(m[2], 16); return badV4((hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff); }
    if (/^::ffff:\d+\.\d+\.\d+\.\d+$/.test(x)) return badV4(...x.slice(7).split(".").map(Number));
  }
  return false;
}

function assertHttpsUrl(raw, label) {
  if (typeof raw !== "string" || !raw.trim()) throw mkErr("INVALID_URL", label);
  const s = cleanText(raw); if (hasLeakOrSecret(s)) throw mkErr("LAW6_LEAK_OR_SECRET_BLOCKED", label);
  let u; try { u = new URL(s); } catch { throw mkErr("INVALID_URL", label); }
  if (u.protocol !== "https:") throw mkErr("INSECURE_URL_PROTOCOL", label);
  if (u.username || u.password) throw mkErr("URL_CREDENTIALS_FORBIDDEN", label);
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase().replace(/\.+$/, "");
  if (!host || host.includes("%") || /^(?:localhost|ip6-localhost|metadata)$|\.(?:localhost|local|internal|localdomain)$/.test(host)) throw mkErr("SSRF_BLOCKED_HOST", label);
  if (net.isIP(host)) { if (isBlockedIp(host)) throw mkErr("SSRF_BLOCKED_IP", label); }
  else if (!host.includes(".")) throw mkErr("SSRF_BLOCKED_HOST", label);
  return u.toString();
}

const mkUrlChk = (errs) => (v, l) => { try { assertHttpsUrl(v, l); } catch (e) { errs.push(e.code || "INVALID_URL"); } };

function assertSafeValue(val, label = "payload", depth = 0) {
  if (depth > 16) throw mkErr("MAX_DEPTH", label);
  if (val === null || typeof val === "boolean") return val;
  if (typeof val === "number") { if (!Number.isFinite(val)) throw mkErr("NON_FINITE_NUMBER", label); return Object.is(val, -0) ? 0 : val; }
  if (typeof val === "string") { if (hasLeakOrSecret(val)) throw mkErr("LAW6_LEAK_OR_SECRET_BLOCKED", label); return cleanText(val); }
  if (utilTypes.isProxy(val)) throw mkErr("PROXY_REJECTED", label);
  if (Array.isArray(val)) return val.map((x, i) => assertSafeValue(x, `${label}[${i}]`, depth + 1));
  if (typeof val === "object") { const o = assertPlainObject(val, label), out = {}; for (const [k, v] of Object.entries(o)) { if (hasLeakOrSecret(k)) throw mkErr("LAW6_KEY_LEAK", k); if (v !== undefined) out[cleanText(k)] = assertSafeValue(v, `${label}.${k}`, depth + 1); } return out; }
  throw mkErr("UNSUPPORTED_TYPE", `${label}:${typeof val}`);
}

const resolveTs = (o) => { const ts = typeof o.generated_at_utc === "string" ? o.generated_at_utc : "2026-12-30T00:00:00Z"; if (Number.isNaN(Date.parse(ts))) throw mkErr("INVALID_TIMESTAMP", "generated_at_utc"); return ts; };

// 1. TRIPLE MACHINE-READABLE DISCOVERY BUNDLE (STAGED ONLY)
const SITE = "https://dreamnet.ink";
export function buildMcpServerCard(rawOpts = {}) {
  const ts = resolveTs(assertSafeValue(rawOpts, "mcpOpts"));
  return assertSafeValue({
    schema_version: "sep-2127.mcp-server-card.v1", well_known_path: "/.well-known/mcp.json", protocolVersion: MCP_PROTOCOL_VERSION, stateless: true, generated_at_utc: ts, public_class: true, authority_granted: false,
    serverInfo: { name: "dreamnet-mcp-core", title: "DreamNet Public Verification & Telemetry MCP", version: "1.0.0", description: "Stateless read-only verification, evidence pack, and public telemetry pointer surface." },
    transport: { type: "streamable-http", endpoint: `${DEFAULT_MCP_AUDIENCE}/mcp`, requiredHeaders: ["Mcp-Method", "Mcp-Name", "Mcp-Protocol-Version"] },
    authentication: { scheme: "oauth2.1", resource: DEFAULT_MCP_AUDIENCE, resource_metadata: `${DEFAULT_MCP_AUDIENCE}/.well-known/oauth-protected-resource`, grant_types: [RFC8693_TOKEN_EXCHANGE_GRANT], passthrough_forbidden: true, scopes_supported: ["dreamnet:verify:read", "dreamnet:evidence:read", "dreamnet:catalog:read", "dreamnet:headwaters:read"] },
    capabilities: { tools: { listChanged: false, dynamic_dump_omitted: true, catalog_ref: `${SITE}/.well-known/ai-catalog.json` }, resources: { subscribe: false, listChanged: false, catalog_ref: `${SITE}/.well-known/ai-catalog.json` }, prompts: { listChanged: false } },
    capability_pointers: [{ kind: "catalog", href: `${SITE}/.well-known/ai-catalog.json` }, { kind: "agent_card", href: `${SITE}/.well-known/agent-card.json` }, { kind: "verify_surface", href: `${SITE}/verify` }]
  }, "mcpCard");
}
export function buildA2aAgentCard(rawOpts = {}) {
  const ts = resolveTs(assertSafeValue(rawOpts, "a2aOpts")), mkS = (id, name, description, tags, inputModes = ["application/json"]) => ({ id, name, description, tags, inputModes, outputModes: ["application/json"] });
  return assertSafeValue({
    schema_version: "a2a.agent-card.v1.0", well_known_path: "/.well-known/agent-card.json", a2aVersion: A2A_PROTOCOL_VERSION, protocolVersion: "1.0.0", generated_at_utc: ts,
    name: "DreamNet Independent Verification & Evidence Pack Agent", description: "Offline-verifiable Ed25519 receipt validation, prepublish hygiene gating, and insurer evidence pack synthesis.",
    url: `${SITE}/a2a`, version: "1.0.0", public_class: true, authority_granted: false,
    authority_notice: { authority_granted: false, external_push_allowed: false, advisory_only: true, statement: "Produces deterministic verification evidence only; grants zero execution, legal, or publishing authority." },
    provider: { organization: "DreamNet", url: SITE }, defaultInputModes: ["application/json", "text/plain"], defaultOutputModes: ["application/json"],
    capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: true },
    securitySchemes: { oauth2_token_exchange: { type: "oauth2", description: "OAuth 2.1 with RFC 8693 token exchange; raw upstream passthrough rejected.", flows: { clientCredentials: { tokenUrl: "https://auth.dreamnet.ink/oauth/token", scopes: { "dreamnet:verify:read": "Verify Ed25519 receipts & Merkle proofs", "dreamnet:evidence:read": "Read public insurer evidence packs" } } } }, public_read_bearer: { type: "http", scheme: "bearer", bearerFormat: "JWT" } },
    security: [{ oauth2_token_exchange: ["dreamnet:verify:read", "dreamnet:evidence:read"] }],
    skills: [
      mkS("verify-ed25519-receipt", "Verify Ed25519 Receipt", "Verify canonical SHA-256 + Ed25519 signatures on DreamNet artifacts.", ["verification", "ed25519", "merkle"]),
      mkS("build-insurer-evidence-pack", "Build Insurer Evidence Pack", "Assemble Law-6 scrubbed audit receipts for insurer review.", ["evidence-pack", "audit", "law6"]),
      mkS("audit-mcp-auth-boundary", "Audit MCP Auth Boundary", "Inspect MCP 2026-07-28 headers, RFC 8693 scope, and FastAPI app.mcp() coverage.", ["mcp", "oauth2.1", "security"], ["application/json", "text/plain"])
    ]
  }, "agentCard");
}
export function buildAiCatalog(rawOpts = {}) {
  const ts = resolveTs(assertSafeValue(rawOpts, "catalogOpts")), p = (id, role) => ({ id, name: id, role, runtime: "node-esm", zero_deps: true, url: `${SITE}/oss/${id}` });
  return assertSafeValue({
    schema_version: "dreamnet.ai-catalog.v1", well_known_path: "/.well-known/ai-catalog.json", generated_at_utc: ts, site: SITE, public_class: true, authority_granted: false,
    protocols: { mcp: { well_known: `${DEFAULT_MCP_AUDIENCE}/.well-known/mcp.json`, protocol_version: MCP_PROTOCOL_VERSION, stateless: true }, a2a: { well_known: `${SITE}/.well-known/agent-card.json`, protocol_version: A2A_PROTOCOL_VERSION, authority_granted: false } },
    oss_packages: [p("wire3", "Deterministic agent wire framing & Ed25519 envelope verifier"), p("dogfood-gate", "Pre-publish hygiene, secret/leak scanner, and governance fence"), p("skillclaw-feeder", "Honest capture-at-source SkillClaw v2.2 session exporter"), p("insurer-evidence-pack", "Deterministic offline evidence bundle and receipt packager")],
    feeds: [{ id: "gods-eye-tv-headwaters", name: "God's Eye TV V4.4-HEADWATERS", public_class: true, cost_usd_month: 0, stream_url: `${SITE}/gods-eye/broadcast`, json_url: `${SITE}/api/headwaters/latest.json`, verify_url: `${SITE}/verify` }]
  }, "aiCatalog");
}

export function buildWellKnownDiscoveryBundle(rawOpts = {}) {
  const o = assertSafeValue(rawOpts, "bundleOpts");
  const b = { schema_version: "dreamnet.well-known-discovery-bundle.v1", staged_only: true, live_deploy: false, files: { "/.well-known/mcp.json": buildMcpServerCard(o), "/.well-known/agent-card.json": buildA2aAgentCard(o), "/.well-known/ai-catalog.json": buildAiCatalog(o) } };
  return { ...b, bundle_sha256: sha256Hex(canonicalJson(b)) };
}

export function validateMcpServerCard(rawCard) {
  const c = assertSafeValue(rawCard, "mcpCard"), e = [], chk = mkUrlChk(e);
  if (c.protocolVersion !== MCP_PROTOCOL_VERSION) e.push("INVALID_MCP_PROTOCOL_VERSION");
  if (c.stateless !== true) e.push("MCP_MUST_BE_STATELESS");
  if (c.authority_granted !== false) e.push("AUTHORITY_GRANTED_MUST_BE_FALSE");
  if (c.public_class !== true) e.push("PUBLIC_CLASS_REQUIRED");
  if (!c.serverInfo?.name) e.push("MISSING_SERVER_INFO_NAME");
  if ("tools" in c || Array.isArray(c.capabilities?.tools?.items) || Array.isArray(c.capabilities?.tools?.list)) e.push("DYNAMIC_TOOL_DUMP_BLOAT_FORBIDDEN");
  if (c.authentication?.scheme !== "oauth2.1" || c.authentication?.passthrough_forbidden !== true) e.push("OAUTH21_NON_PASSTHROUGH_REQUIRED");
  for (const [u, l, req] of [[c.transport?.endpoint, "endpoint", 1], [c.authentication?.resource_metadata, "resource_metadata", 1], [c.authentication?.resource, "resource"], [c.capabilities?.tools?.catalog_ref, "tools_ref"], [c.capabilities?.resources?.catalog_ref, "res_ref"]]) if (u !== undefined || req) chk(u, l);
  if (!Array.isArray(c.capability_pointers) || !c.capability_pointers.length) e.push("MISSING_CAPABILITY_POINTERS");
  else c.capability_pointers.forEach((p, i) => chk(p?.href, `ptr[${i}]`));
  return { ok: e.length === 0, errors: e };
}
export function validateA2aAgentCard(rawCard) {
  const c = assertSafeValue(rawCard, "agentCard"), e = [], chk = mkUrlChk(e);
  if (String(c.a2aVersion ?? "") !== A2A_PROTOCOL_VERSION) e.push("INVALID_A2A_VERSION");
  if (c.authority_granted !== false || c.authority_notice?.authority_granted !== false) e.push("AUTHORITY_GRANTED_MUST_BE_FALSE");
  if (!Array.isArray(c.defaultInputModes) || !c.defaultInputModes.length) e.push("MISSING_INPUT_MODES");
  if (!Array.isArray(c.defaultOutputModes) || !c.defaultOutputModes.length) e.push("MISSING_OUTPUT_MODES");
  if (!c.securitySchemes || typeof c.securitySchemes !== "object" || Array.isArray(c.securitySchemes) || !Object.keys(c.securitySchemes).length) e.push("MISSING_SECURITY_SCHEMES");
  if (!Array.isArray(c.skills) || !c.skills.length) e.push("MISSING_A2A_SKILLS");
  chk(c.url, "url"); if (c.provider?.url !== undefined) chk(c.provider.url, "provider.url");
  if (c.securitySchemes && typeof c.securitySchemes === "object" && !Array.isArray(c.securitySchemes)) {
    for (const sc of Object.values(c.securitySchemes)) if (sc && typeof sc === "object") {
      if (sc.openIdConnectUrl !== undefined) chk(sc.openIdConnectUrl, "oidcUrl");
      if (sc.flows && typeof sc.flows === "object") for (const fl of Object.values(sc.flows)) if (fl && typeof fl === "object") for (const uf of ["tokenUrl", "authorizationUrl", "refreshUrl"]) if (fl[uf] !== undefined) chk(fl[uf], uf);
    }
  }
  return { ok: e.length === 0, errors: e };
}
export function validateAiCatalog(rawCatalog) {
  const c = assertSafeValue(rawCatalog, "aiCatalog"), e = [], chk = mkUrlChk(e);
  if (c.public_class !== true || c.authority_granted !== false) e.push("LAW6_PUBLIC_NO_AUTHORITY_REQUIRED");
  const ids = new Set((Array.isArray(c.oss_packages) ? c.oss_packages : []).map((p) => p?.id || p?.name));
  for (const id of ["wire3", "dogfood-gate", "skillclaw-feeder", "insurer-evidence-pack"]) if (!ids.has(id)) e.push(`MISSING_OSS_PACKAGE_${id.toUpperCase()}`);
  if (!Array.isArray(c.feeds) || !c.feeds.some((f) => f?.id === "gods-eye-tv-headwaters" && f?.public_class === true)) e.push("MISSING_GODS_EYE_TV_FEED");
  if (c.site !== undefined) chk(c.site, "site");
  chk(c.protocols?.mcp?.well_known, "mcp"); chk(c.protocols?.a2a?.well_known, "a2a");
  if (Array.isArray(c.oss_packages)) c.oss_packages.forEach((p, i) => { if (p?.url !== undefined) chk(p.url, `pkg[${i}]`); });
  if (Array.isArray(c.feeds)) c.feeds.forEach((f, i) => { if (f && typeof f === "object") for (const k of ["stream_url", "json_url", "verify_url"]) if (f[k] !== undefined) chk(f[k], `feed[${i}].${k}`); });
  return { ok: e.length === 0, errors: e };
}

export function validateWellKnownDiscoveryBundle(rawBundle) {
  const b = assertSafeValue(rawBundle, "bundle"), f = assertPlainObject(b.files, "bundle.files");
  const mcp = validateMcpServerCard(f["/.well-known/mcp.json"]), a2a = validateA2aAgentCard(f["/.well-known/agent-card.json"]), cat = validateAiCatalog(f["/.well-known/ai-catalog.json"]);
  const errors = [...mcp.errors.map((x) => `mcp:${x}`), ...a2a.errors.map((x) => `a2a:${x}`), ...cat.errors.map((x) => `catalog:${x}`)];
  if (b.staged_only !== true || b.live_deploy !== false) errors.push("STAGED_ONLY_REQUIRED");
  const { bundle_sha256: decl, ...rest } = b; if (decl && decl !== sha256Hex(canonicalJson(rest))) errors.push("BUNDLE_SHA256_MISMATCH");
  return { ok: errors.length === 0, errors, checks: { mcp, a2a, ai_catalog: cat } };
}

// 2. MCP 2026-07-28 STATELESS HEADER & OAUTH 2.1 BOUNDARY VALIDATOR
function normalizeHeadersSafe(input) {
  const out = Object.create(null); if (input === null || input === undefined) return out;
  if (utilTypes.isProxy(input)) throw mkErr("PROXY_REJECTED", "headers");
  for (const [k, v] of (typeof input.entries === "function" ? [...input.entries()] : Object.entries(assertPlainObject(input, "headers")))) {
    const kl = cleanText(String(k)).toLowerCase(); if (hasLeakOrSecret(kl)) throw mkErr("LAW6_KEY_LEAK", kl);
    if (v === undefined || v === null) continue;
    const sv = Array.isArray(v) ? v.map((x) => assertSafeValue(x, kl)).join(",") : typeof v === "string" ? cleanText(v) : String(assertSafeValue(v, kl));
    if (typeof v === "string" && hasLeakOrSecret(v, kl === "authorization")) throw mkErr("LAW6_LEAK_OR_SECRET_BLOCKED", kl);
    out[kl] = sv;
  }
  return out;
}

function decodeJwtPayload(token) {
  const parts = String(token).split(".");
  if (parts.length !== 3 || parts.some((p) => !/^[A-Za-z0-9_-]+$/.test(p))) return null;
  try { const jt = Buffer.from(parts[1], "base64url").toString("utf8"); if (jt.length > 65536) return null; const p = JSON.parse(jt); return p && typeof p === "object" && !Array.isArray(p) ? assertSafeValue(p, "jwtClaims") : null; } catch (e) { if (e && e.code) throw e; return null; }
}

const PASSTHROUGH_HDRS = ["x-upstream-token", "x-forwarded-access-token", "x-original-authorization", "x-raw-oauth-token"];
const isFinNum = (x) => typeof x === "number" && Number.isFinite(x);

export function validateMcp2026Request(requestOrHeaders, rawOpts = {}) {
  const opts = assertSafeValue(rawOpts, "mcpReqOpts");
  if (opts.nowSec !== undefined && (!isFinNum(opts.nowSec) || opts.nowSec < 0)) throw mkErr("INVALID_NOW_SEC", "nowSec >= 0");
  if (utilTypes.isProxy(requestOrHeaders)) throw mkErr("PROXY_REJECTED", "req");
  let hdrIn, reqUrl = null;
  if (requestOrHeaders && typeof requestOrHeaders === "object" && typeof requestOrHeaders.entries === "function") hdrIn = requestOrHeaders;
  else { const r = assertPlainObject(requestOrHeaders, "req"); if ("headers" in r) { hdrIn = r.headers; if (r.url !== undefined) reqUrl = assertSafeValue(r.url, "req.url"); } else hdrIn = r; }
  const h = normalizeHeadersSafe(hdrIn), err = [], aud = typeof opts.expectedAudience === "string" ? opts.expectedAudience : DEFAULT_MCP_AUDIENCE;
  if (hasLeakOrSecret(aud)) throw mkErr("LAW6_LEAK_OR_SECRET_BLOCKED", "aud");
  const pv = cleanText(h["mcp-protocol-version"] ?? ""); if (pv && pv !== MCP_PROTOCOL_VERSION) err.push("MCP_PROTOCOL_VERSION_MISMATCH");
  const mm = cleanText(h["mcp-method"] ?? ""), mn = cleanText(h["mcp-name"] ?? "");
  if (hasLeakOrSecret(mm) || hasLeakOrSecret(mn)) throw mkErr("LAW6_LEAK_OR_SECRET_BLOCKED", "mcp");
  if (!mm || !MCP_METH_RE.test(mm)) err.push("MISSING_OR_INVALID_MCP_METHOD_HEADER");
  if (!mn || !MCP_NAME_RE.test(mn) || mn.includes("..")) err.push("MISSING_OR_INVALID_MCP_NAME_HEADER");
  if (Array.isArray(opts.allowedMethods) && mm && !opts.allowedMethods.includes(mm)) err.push("MCP_METHOD_NOT_ALLOWED");
  for (const k of PASSTHROUGH_HDRS) if (h[k]) err.push(`RAW_UPSTREAM_PASSTHROUGH_HEADER_${k.toUpperCase().replace(/-/g, "_")}`);
  if (reqUrl && /[?&](access_token|token)=/i.test(String(reqUrl))) err.push("QUERY_STRING_TOKEN_FORBIDDEN");
  const authMatch = /^Bearer\s+(\S+)$/i.exec(cleanText(h["authorization"] ?? "")); if (!authMatch) err.push("MISSING_OR_INVALID_BEARER_AUTH");
  const cl = opts.tokenClaims !== undefined ? assertSafeValue(opts.tokenClaims, "tokenClaims") : (authMatch ? decodeJwtPayload(authMatch[1]) : null);
  let scopes = [], actor = null;
  if (!cl) err.push("MISSING_OR_UNPARSEABLE_TOKEN_CLAIMS");
  else {
    if (cl.passthrough === true || cl.upstream_raw_token || cl.raw_upstream_token || cl.token_use === "upstream") err.push("RAW_UPSTREAM_TOKEN_PASSTHROUGH_REJECTED");
    if (cl.upstream_iss && cl.iss && cl.upstream_iss === cl.iss) err.push("UNEXCHANGED_UPSTREAM_ISSUER_REJECTED");
    const auds = Array.isArray(cl.aud) ? cl.aud : typeof cl.aud === "string" ? [cl.aud] : [];
    if (!auds.length || auds.includes("*") || !auds.includes(aud)) err.push("TOKEN_AUDIENCE_MISMATCH");
    const hasAct = Boolean(cl.act && typeof cl.act === "object" && !Array.isArray(cl.act) && typeof cl.act.sub === "string" && cl.act.sub.trim());
    if (hasAct) { if (hasLeakOrSecret(cl.act.sub)) throw mkErr("LAW6_LEAK_OR_SECRET_BLOCKED", "act.sub"); actor = cl.act.sub; }
    if (!hasAct && cl.grant_type !== RFC8693_TOKEN_EXCHANGE_GRANT && cl.rfc8693_exchanged !== true) err.push("MISSING_RFC8693_EXCHANGE_CLAIM");
    scopes = Array.isArray(cl.scp) ? cl.scp.map(cleanText).filter(Boolean) : typeof cl.scope === "string" ? cl.scope.split(/\s+/).map(cleanText).filter(Boolean) : [];
    if (scopes.some((sc) => hasLeakOrSecret(sc))) throw mkErr("LAW6_LEAK_OR_SECRET_BLOCKED", "scope");
    if (!scopes.length) err.push("MISSING_RFC8693_SCOPED_CLAIM");
    for (const rs of (Array.isArray(opts.requiredScopes) ? opts.requiredScopes : [])) if (!scopes.includes(rs)) err.push(`MISSING_REQUIRED_SCOPE_${rs}`);
    const now = isFinNum(opts.nowSec) ? opts.nowSec : Math.floor(Date.now() / 1000);
    if (!isFinNum(cl.exp)) err.push("MISSING_OR_INVALID_TOKEN_EXP"); else if (cl.exp <= now) err.push("TOKEN_EXPIRED");
    if (cl.nbf !== undefined) { if (!isFinNum(cl.nbf)) err.push("INVALID_TOKEN_NBF"); else if (cl.nbf > now + 60) err.push("TOKEN_NOT_YET_VALID"); }
    if (cl.iat !== undefined && !isFinNum(cl.iat)) err.push("INVALID_TOKEN_IAT");
  }
  return { ok: !err.length, code: !err.length ? "OK" : err[0], errors: err, protocol_version: pv || MCP_PROTOCOL_VERSION, mcp_method: mm || null, mcp_name: mn || null, audience: aud, scopes, actor };
}

// 3. FASTAPI 0.169.0 app.mcp() AUTH-DEPENDENCY GAP AUDITOR
function stripPyComments(line) {
  let s = false, d = false, e = false;
  for (let i = 0; i < line.length; i += 1) { const c = line[i]; if (e) { e = false; continue; } if (c === "\\") { e = true; continue; } if (c === "'" && !d) s = !s; else if (c === '"' && !s) d = !d; else if (c === "#" && !s && !d) return line.slice(0, i); }
  return line;
}
function collectCallBlock(lines, startIdx) {
  let buf = "", depth = 0, opened = false;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + 40); i += 1) {
    const seg = stripPyComments(lines[i]); buf += (i > startIdx ? "\n" : "") + seg;
    for (const ch of seg) { if (ch === "(") { depth += 1; opened = true; } else if (ch === ")") depth -= 1; }
    if (opened && depth <= 0) return { block: buf, endIdx: i };
  }
  return { block: buf, endIdx: startIdx };
}
function collectDefBlock(lines, startIdx) {
  const out = []; let di = null;
  for (let i = startIdx; i < Math.min(lines.length, startIdx + 60); i += 1) {
    const s = stripPyComments(lines[i]); out.push(s); if (!s.trim()) continue;
    if (di === null) { const m = /^(\s*)(?:async\s+)?def\s+/.exec(s); if (m) di = m[1].length; }
    else { const id = s.search(/\S/); if (id !== -1 && id <= di) { out.pop(); break; } }
  }
  return out.join("\n");
}

const MCP_CALL_RE = /\b([A-Za-z_]\w*)\.mcp\s*\(|\bFastMCP\s*\(|\b([A-Za-z_]\w*)\.mount\s*\(\s*["'][^"']*mcp/i;
const FA_INIT_RE = /\b([A-Za-z_]\w*)\s*=\s*FastAPI\s*\(/, ROUTE_RE = /@[A-Za-z_]\w*\.(get|post|put|patch|delete|api_route|websocket)\s*\(/i;
const DEP_RE = /\b(?:Depends|Security)\s*\(\s*([A-Za-z_][\w.]*)/g, KW_AUTH_RE = /\b(auth|auth_middleware|token_verifier|oauth_provider|verifier)\s*=\s*(?!None\b|False\b)([A-Za-z_][\w.(]*)/;
const NONEMPTY_DEP_RE = /\bdependencies\s*=\s*\[\s*(?:Depends|Security)\s*\(/, INSEC_MCP_RE = /\b(?:auth\s*=\s*None|allow_anonymous\s*=\s*True|verify_token\s*=\s*False)\b/;
const HTTP_MW_RE = /@(?:[A-Za-z_]\w*)\.middleware\s*\(\s*["']http["']\s*\)/, ADD_MW_RE = /\badd_middleware\s*\(/;
const NON_AUTH_MW_RE = /\badd_middleware\s*\(\s*(?:CORSMiddleware|GZipMiddleware|TrustedHostMiddleware|HTTPSRedirectMiddleware|SessionMiddleware|ProxyHeadersMiddleware|WSGIMiddleware)\b/;
const AUTH_ENF_RE = /\b(?:require_\w*|verify_\w*|authenticate\w*|check_auth\w*|validate_token\w*|jwt\.decode|HTTPException|JSONResponse)\b|\bstatus_code\s*=\s*40[13]\b/i;

export function auditFastApiMcpAuth(sourceCode, rawOpts = {}) {
  if (typeof sourceCode !== "string") throw mkErr("INVALID_SOURCE_CODE", "sourceCode must be string");
  const opts = assertSafeValue(rawOpts, "auditOpts"), filename = typeof opts.filename === "string" ? cleanText(opts.filename) : "<inline.py>";
  const lines = sourceCode.split(/\r?\n/), faApps = new Set(), mounts = [], rDeps = [], mws = [], extra = [];
  let appDeps = false, ptRisk = false;
  for (let i = 0; i < lines.length; i += 1) {
    const cl = stripPyComments(lines[i]); if (!cl.trim()) continue;
    const fa = FA_INIT_RE.exec(cl); if (fa) { faApps.add(fa[1]); if (NONEMPTY_DEP_RE.test(collectCallBlock(lines, i).block)) appDeps = true; }
    if (HTTP_MW_RE.test(cl)) { const fn = collectDefBlock(lines, i); mws.push({ line: i + 1, protects_mcp: /(?:url\.path|startswith|\/mcp\b|\bmcp\b)/i.test(fn) && AUTH_ENF_RE.test(fn) && /(?:oauth|bearer|jwt|token|auth)/i.test(fn) }); }
    else if (ADD_MW_RE.test(cl)) {
      const { block } = collectCallBlock(lines, i);
      if (/\badd_middleware\s*\(\s*CORSMiddleware\b/.test(block) && /\ballow_origins\s*=\s*\[\s*["']\*["']\s*\]/.test(block) && /\ballow_credentials\s*=\s*True\b/.test(block)) extra.push({ code: "MCP_INSECURE_CORS_CONFIG", severity: "BLOCK", line: i + 1, message: "CORSMiddleware wildcard origins ['*'] with allow_credentials=True." });
      if (NON_AUTH_MW_RE.test(block)) mws.push({ line: i + 1, protects_mcp: false });
      else { const cls = (/\badd_middleware\s*\(\s*([A-Za-z_][\w.]*)/.exec(block) || [])[1] || "", san = block.replace(/\b(?:allow_origins|allow_headers|allow_methods|expose_headers|allowed_hosts)\s*=\s*\[[^\]]*\]/g, ""); mws.push({ line: i + 1, protects_mcp: /(?:auth|oauth|bearer|jwt|token|verif|secur)/i.test(cls) && (/\/mcp\b|\bmcp\b/i.test(cls) || /\/mcp\b|\bmcp\b/i.test(san) || KW_AUTH_RE.test(san)) }); }
    }
    if (/x-upstream-token|x-forwarded-access-token/i.test(cl)) ptRisk = true;
    if (ROUTE_RE.test(cl)) { const win = lines.slice(i, Math.min(lines.length, i + 12)).map(stripPyComments).join("\n"); DEP_RE.lastIndex = 0; for (let dm; (dm = DEP_RE.exec(win)) !== null;) rDeps.push({ line: i + 1, dependency: dm[1] }); }
    if (MCP_CALL_RE.test(cl)) { const { block, endIdx } = collectCallBlock(lines, i); mounts.push({ line: i + 1, end_line: endIdx + 1, kind: /\.mcp\s*\(/.test(cl) ? "app.mcp()" : /FastMCP\s*\(/.test(cl) ? "FastMCP()" : "app.mount(mcp)", has_explicit_kw_auth: KW_AUTH_RE.test(block), has_explicit_depends: NONEMPTY_DEP_RE.test(block), has_insecure_flag: INSEC_MCP_RE.test(block) }); }
  }
  const hasMw = mws.some((m) => m.protects_mcp), findings = [...extra]; let prot = 0;
  for (const m of mounts) {
    if (m.has_insecure_flag) findings.push({ code: "MCP_INSECURE_AUTH_CONFIG", severity: "BLOCK", line: m.line, kind: m.kind, message: `${m.kind} disables MCP auth` });
    else if (m.has_explicit_kw_auth || m.has_explicit_depends || hasMw) prot += 1;
    else { const note = rDeps.length ? `Routes rely on FastAPI Depends(${[...new Set(rDeps.map((d) => d.dependency))].join(", ")}), which does NOT cover ${m.kind}.` : appDeps ? "FastAPI(dependencies=...) does not cover ASGI MCP mount." : "No MCP auth middleware/verifier."; findings.push({ code: "MCP_AUTH_DEPENDENCY_GAP", severity: "BLOCK", line: m.line, kind: m.kind, message: `${m.kind} lacks MCP auth. ${note}` }); }
  }
  if (ptRisk) findings.push({ code: "MCP_UPSTREAM_TOKEN_PASSTHROUGH_RISK", severity: "WARN", line: 1, message: "Upstream token forwarding header." });
  return { filename, fastapi_detected: faApps.size > 0 || rDeps.length > 0 || /\bfastapi\b/i.test(sourceCode), mcp_mount_count: mounts.length, mcp_mounts: mounts, route_depends_count: rDeps.length, mcp_auth_protected_count: prot, asgi_middleware_protects_mcp: hasMw, findings, verdict: findings.some((f) => f.severity === "BLOCK") ? "GAP" : "PASS" };
}

export function scanDirectoryForFastApiMcp(rootDir, rawOpts = {}) {
  if (typeof rootDir !== "string" || !rootDir.trim()) throw mkErr("INVALID_ROOT_DIR", "rootDir");
  const opts = assertSafeValue(rawOpts, "scanOpts"), maxDepth = opts.maxDepth === undefined ? 6 : opts.maxDepth;
  if (typeof maxDepth !== "number" || !Number.isInteger(maxDepth) || maxDepth < 0 || maxDepth > MAX_SCAN_DEPTH) throw mkErr("INVALID_MAX_DEPTH", "maxDepth");
  const skip = new Set(".git node_modules .venv venv .cache __pycache__ .npm .local .antigravity-server .gnupg .config".split(" ")), scanned = [];
  const walk = (dir, depth) => {
    if (depth > maxDepth) return;
    let ents; try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const ent of ents.sort((a, b) => a.name.localeCompare(b.name))) {
      if (skip.has(ent.name) || ent.isSymbolicLink()) continue;
      const abs = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(abs, depth + 1);
      else if (ent.isFile() && ent.name.endsWith(".py")) { const src = fs.readFileSync(abs, "utf8"); if (/\b(?:fastapi|FastMCP|\.mcp\s*\()/i.test(src)) scanned.push(auditFastApiMcpAuth(src, { filename: path.relative(rootDir, abs) || ent.name })); }
    }
  };
  walk(path.resolve(rootDir), 0);
  return { files_matched: scanned.length, gap_count: scanned.filter((r) => r.verdict === "GAP").length, results: scanned };
}
