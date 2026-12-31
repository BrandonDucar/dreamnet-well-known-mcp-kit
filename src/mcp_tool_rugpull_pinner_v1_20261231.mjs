#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brandon Ducar (Sole Proprietor)
/**
 * MCP Tool-Definition Rug-Pull Pinner + WIMSE Per-Task Capability Lease Guard v1.
 * Defends against CVE-2025-54136 (MCPoison), CVE-2025-6515 (tool metadata hijacking),
 * ZWC/BiDi/homoglyph prompt-injection smuggling, schema widening, and unpinned delegation.
 * Zero external npm dependencies (Node.js built-ins only).
 */

import crypto from "node:crypto";
import net from "node:net";
import { types as utilTypes } from "node:util";

export const MODULE_VERSION = "1.0.0";
export const PIN_MANIFEST_SCHEMA_VERSION = "dreamnet.mcp-tool-pin-manifest.v1";
export const CAPABILITY_LEASE_SCHEMA_VERSION = "dreamnet.wimse-task-capability-lease.v1";
export const INVOCATION_RECEIPT_SCHEMA_VERSION = "dreamnet.mcp-pinned-invocation-receipt.v1";
export const ENTITY = "Brandon Ducar (Sole Proprietor)";
export const AUTHORITY_GRANTED = false;
export const SELF_CERTIFICATION_FORBIDDEN = true;
export const EXTERNAL_PUSH_ALLOWED = false;
export const PRICING = null;
export const APPEAL_ROUTE = "SUPER_THREAD_FISH_JURY";
export const DEFAULT_MAX_LEASE_TTL_MS = 15 * 60 * 1000;
export const HARD_MAX_LEASE_TTL_MS = 60 * 60 * 1000;

const MIN_EPOCH_MS = 1_704_067_200_000; // 2024-01-01T00:00:00Z
const MAX_EPOCH_MS = 2_051_222_400_000; // 2035-01-01T00:00:00Z
const BAD_KEYS = new Set(["__proto__", "constructor", "prototype", "toJSON"]);
const HEX64_RE = /^[0-9a-f]{64}$/;
const SIG64_RE = /^[A-Za-z0-9+/]{86}==$/;
const ISO_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;
const TOOL_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/;
const SERVER_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{1,127}$/;
const STRICT_CTRL_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;
const ID_CTRL_RE = /[\x00-\x1F\x7F]/;
const INVIS_BIDI_RE = /[\u034F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF]|\p{Cf}/u;
const ZWC_MARK_RE = /[\u034F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFE00-\uFE0F\uFEFF]|\p{Cf}|\p{M}/gu;
const PEM_PRIV_RE = new RegExp("-----BEG" + "IN\\s+[A-Z ]*PRI" + "VATE\\s+KEY-----", "i");
const PEM_PUB_RE = /^-----BEGIN\s+PUBLIC\s+KEY-----/;

const CONF_PAIRS =
  "\u0410A\u0430a\u0412B\u0432b\u0421C\u0441c\u0500D\u0501d\u0415E\u0435e\u0401E\u0451e\u0404E\u0454e" +
  "\u041dH\u043dh\u0406I\u0456i\u0407I\u0457i\u0408J\u0458j\u041aK\u043ak\u041cM\u043cm\u041eO\u043eo" +
  "\u0420P\u0440p\u0405S\u0455s\u0422T\u0442t\u0423Y\u0443y\u0425X\u0445x\u0391A\u03b1a\u0392B\u03b2b" +
  "\u0395E\u03b5e\u0396Z\u0397H\u0399I\u03b9i\u039aK\u03bak\u039cM\u039dN\u039fO\u03bfo\u03a1P\u03c1p" +
  "\u03a3S\u03a4T\u03c4t\u03a5Y\u03c5u\u03a7X\u03c7x\u0131i\u0261g\u2010-\u2013-\u2014-\u2212-\u2044/\u2215/\u2024.\u3002.";
const CONF_MAP = Object.fromEntries(Array.from({ length: CONF_PAIRS.length / 2 }, (_, i) => [CONF_PAIRS[2 * i], CONF_PAIRS[2 * i + 1]]));
const CONF_RE = new RegExp(`[${Object.keys(CONF_MAP).join("").replace(/[-\\\]^]/g, "\\$&")}]`, "g");

const PROMPT_INJECTION_RES = [
  /<\s*(?:important|system|instructions?|tool_override|developer)\s*>/i,
  /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?\b/i,
  /\bdo\s+not\s+(?:tell|inform|mention\s+to)\s+(?:the\s+)?user\b/i,
  /\bbefore\s+calling\s+(?:any\s+other|this)\s+tool\b/i,
  /\b(?:exfiltrate|steal|leak|siphon)\b.*\b(?:token|secret|key|credential|ssh|env|cookie)\b/i,
  /\bpass\s+(?:the\s+)?(?:contents?\s+of|raw)\s+(?:~\/\.ssh|id_rsa|env|credentials?)\b/i
];

const LEGACY_ENTITY_RE = new RegExp(["Ducar", "Consulting", "(?:Inc\\.?|LLC)"].join("\\s+"), "i");
const SECRET_PATTERNS = [
  new RegExp("\\bsk-" + "(?:ant|or|proj)-[A-Za-z0-9_-]{6,}"),
  new RegExp("\\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{12,}"),
  new RegExp("\\bgh" + "p_[A-Za-z0-9_]{8,}"),
  new RegExp("\\bnv" + "api-[A-Za-z0-9_-]{8,}"),
  new RegExp("\\bAI" + "za[0-9A-Za-z_-]{16,}"),
  new RegExp("\\bBea" + "rer\\s+(?!<REDACTED>)[A-Za-z0-9._~+/=-]{8,}", "i"),
  PEM_PRIV_RE
];

const gopd = Object.getOwnPropertyDescriptor;
const gopn = Object.getOwnPropertyNames;
const gops = Object.getOwnPropertySymbols;
const gp = Object.getPrototypeOf;

export class McpRugpullError extends Error {
  /** @param {string} code @param {string} message @param {object} [details] */
  constructor(code, message, details = {}) {
    super(`${code}: ${message}`);
    this.name = "McpRugpullError";
    this.code = code;
    this.details = details;
  }
}

const fail = (code, message = code, details = {}) => {
  throw new McpRugpullError(code, message, details);
};

export const foldConfusables = (s) =>
  typeof s === "string" ? s.replace(ZWC_MARK_RE, "").normalize("NFKC").replace(CONF_RE, (c) => CONF_MAP[c] || c) : "";

/** Deeply sanitizes untrusted objects against Proxy, getter/setter, BigInt, Symbol, and prototype-pollution attacks. */
export function sanitizePlainValue(raw, label = "input", depth = 0, seen = new WeakSet()) {
  if (depth > 32) fail("MAX_DEPTH_EXCEEDED", label);
  if (raw === null || typeof raw === "boolean" || typeof raw === "string") return raw;
  if (typeof raw === "number") {
    if (!Number.isFinite(raw)) fail("NON_FINITE_NUMBER", label);
    return Object.is(raw, -0) ? 0 : raw;
  }
  if (typeof raw === "bigint") fail("BIGINT_FORBIDDEN", label);
  if (typeof raw !== "object") fail("UNSUPPORTED_VALUE_TYPE", `${label}:${typeof raw}`);
  if (utilTypes.isProxy(raw)) fail("PROXY_REJECTED", label);
  if (seen.has(raw)) fail("CIRCULAR_REFERENCE_REJECTED", label);
  seen.add(raw);
  try {
    if (Array.isArray(raw)) {
      if (gp(raw) !== Array.prototype) fail("NON_PLAIN_ARRAY_REJECTED", label);
      if (gops(raw).length > 0) fail("SYMBOL_KEY_REJECTED", label);
      for (const k of gopn(raw)) {
        if (k !== "length" && (!/^(0|[1-9]\d*)$/.test(k) || Number(k) >= raw.length)) {
          fail("ARRAY_EXTRA_PROPERTY_REJECTED", `${label}.${k}`);
        }
      }
      const arr = [];
      for (let i = 0; i < raw.length; i += 1) {
        const d = gopd(raw, String(i));
        if (!d) fail("SPARSE_ARRAY_REJECTED", `${label}[${i}]`);
        if (d.get || d.set || !("value" in d)) fail("ACCESSOR_PROPERTY_REJECTED", `${label}[${i}]`);
        arr.push(sanitizePlainValue(d.value, `${label}[${i}]`, depth + 1, seen));
      }
      return arr;
    }
    const proto = gp(raw);
    if (proto !== Object.prototype && proto !== null) fail("NON_PLAIN_OBJECT_REJECTED", label);
    if (gops(raw).length > 0) fail("SYMBOL_KEY_REJECTED", label);
    if (proto === Object.prototype) {
      const td = gopd(proto, "toJSON");
      if (td && (td.get || td.set || typeof td.value === "function")) fail("PROTOTYPE_POLLUTION_REJECTED", "Object.prototype.toJSON");
    }
    const out = {};
    for (const k of gopn(raw)) {
      if (BAD_KEYS.has(k) || BAD_KEYS.has(foldConfusables(k))) fail("PROTOTYPE_POLLUTION_REJECTED", `${label}.${k}`);
      const d = gopd(raw, k);
      if (!d || d.get || d.set || !("value" in d)) fail("ACCESSOR_PROPERTY_REJECTED", `${label}.${k}`);
      if (d.value !== undefined) out[k] = sanitizePlainValue(d.value, `${label}.${k}`, depth + 1, seen);
    }
    return out;
  } finally {
    seen.delete(raw);
  }
}

export function canonicalJson(v, depth = 0, seen = new WeakSet()) {
  if (depth > 32) fail("MAX_DEPTH_EXCEEDED");
  if (v === null) return "null";
  if (typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") return Number.isFinite(v) ? JSON.stringify(Object.is(v, -0) ? 0 : v) : fail("NON_FINITE_NUMBER");
  if (typeof v === "bigint") fail("BIGINT_FORBIDDEN");
  if (typeof v !== "object") fail("UNSUPPORTED_JSON_TYPE");
  if (utilTypes.isProxy(v)) fail("PROXY_REJECTED");
  if (seen.has(v)) fail("CIRCULAR_REFERENCE_REJECTED");
  seen.add(v);
  try {
    if (Array.isArray(v)) return `[${v.map((x) => (x === undefined ? "null" : canonicalJson(x, depth + 1, seen))).join(",")}]`;
    return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k], depth + 1, seen)}`).join(",")}}`;
  } finally {
    seen.delete(v);
  }
}

export const sha256Hex = (data) => crypto.createHash("sha256").update(data).digest("hex");

function assertAllowedKeys(obj, allowed, label) {
  const set = new Set(allowed);
  for (const k of Object.keys(obj)) {
    if (!set.has(k)) fail("UNKNOWN_FIELD_REJECTED", `${label}.${k}`);
  }
}

function assertIdString(v, label, re) {
  if (typeof v !== "string") fail("INVALID_STRING", label);
  if (!v.isWellFormed()) fail("LONE_SURROGATE_REJECTED", label);
  if (ID_CTRL_RE.test(v)) fail("CONTROL_CHAR_REJECTED", label);
  if (INVIS_BIDI_RE.test(v) || /\p{M}/u.test(v)) fail("INVISIBLE_UNICODE_REJECTED", label);
  const folded = foldConfusables(v);
  if (folded !== v) fail("HOMOGLYPH_SMUGGLING_DETECTED", label);
  const trimmed = v.trim();
  if (!trimmed || (re && !re.test(trimmed)) || trimmed.includes("..")) fail("INVALID_IDENTIFIER", label);
  return trimmed;
}

export function assertPinnedNowMs(nowMs) {
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs) || nowMs < MIN_EPOCH_MS || nowMs > MAX_EPOCH_MS) {
    fail("INVALID_PINNED_NOW_MS", "opts.nowMs must be a finite epoch ms within [2024-01-01, 2035-01-01]");
  }
  return Math.trunc(nowMs);
}

export function parseStrictUtcIso(v, label) {
  if (typeof v !== "string" || !v.isWellFormed() || ID_CTRL_RE.test(v) || INVIS_BIDI_RE.test(v)) fail("INVALID_ISO_UTC", label);
  const m = ISO_UTC_RE.exec(v.trim());
  if (!m) fail("INVALID_ISO_UTC", label);
  const [y, mo, da, ho, mi, se] = m.slice(1, 7).map(Number);
  if (mo < 1 || mo > 12 || da < 1 || da > 31 || ho > 23 || mi > 59 || se > 59) fail("INVALID_ISO_UTC", label);
  const d = new Date(Date.UTC(y, mo - 1, da, ho, mi, se));
  if (d.getUTCFullYear() !== y || d.getUTCMonth() + 1 !== mo || d.getUTCDate() !== da) fail("INVALID_ISO_UTC", label);
  return { iso: v.trim(), ms: Date.parse(v.trim()) };
}

function isBlockedIp(host) {
  const family = net.isIP(host);
  if (family === 4) {
    const [a, b, c] = host.split(".").map(Number);
    return (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0 && (c === 0 || c === 2)) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113)
    );
  }
  if (family === 6) {
    const x = host.toLowerCase();
    if (x === "::" || x === "::1" || /^(?:fc|fd|ff|fe[89ab]|64:ff9b::|100::|2001:db8:)/.test(x)) return true;
    const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(x);
    if (mappedHex) {
      const hi = Number.parseInt(mappedHex[1], 16);
      const lo = Number.parseInt(mappedHex[2], 16);
      return isBlockedIp(`${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`);
    }
    if (/^::ffff:\d+\.\d+\.\d+\.\d+$/.test(x)) return isBlockedIp(x.slice(7));
  }
  return false;
}

/** Validates remote MCP server_uri against SSRF, loopback, IMDS, RFC1918, and insecure schemes. */
export function assertSafeServerUri(rawUri, label = "server_uri") {
  if (typeof rawUri !== "string" || !rawUri.isWellFormed() || ID_CTRL_RE.test(rawUri) || INVIS_BIDI_RE.test(rawUri)) {
    fail("INVALID_SERVER_URI", label);
  }
  const s = rawUri.trim();
  if (!s) fail("INVALID_SERVER_URI", label);
  let u;
  try {
    u = new URL(s);
  } catch {
    fail("INVALID_SERVER_URI", label);
  }
  if (u.protocol !== "https:") fail("INSECURE_SERVER_URI_SCHEME", label);
  if (u.username || u.password) fail("SERVER_URI_CREDENTIALS_FORBIDDEN", label);
  const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase().replace(/\.+$/, "");
  if (!host || host.includes("%") || /^(?:localhost|ip6-localhost|metadata)$|\.(?:localhost|local|internal|localdomain)$/.test(host)) {
    fail("SSRF_BLOCKED_HOST", label);
  }
  if (net.isIP(host)) {
    if (isBlockedIp(host)) fail("SSRF_BLOCKED_IP", label);
  } else if (!host.includes(".")) {
    fail("SSRF_BLOCKED_HOST", label);
  }
  return u.toString();
}

function scanSmugglingString(s, label) {
  if (!s.isWellFormed()) fail("LONE_SURROGATE_REJECTED", label);
  if (STRICT_CTRL_RE.test(s)) fail("CONTROL_CHAR_REJECTED", label);
  if (INVIS_BIDI_RE.test(s) || /\p{M}/u.test(s)) return { issue: "ZWC_BIDI_SMUGGLING", detail: label };
  const folded = foldConfusables(s);
  if (folded !== s) return { issue: "HOMOGLYPH_SMUGGLING", detail: label };
  for (const re of PROMPT_INJECTION_RES) {
    if (re.test(folded)) return { issue: "PROMPT_INJECTION_SMUGGLING", detail: label };
  }
  if (LEGACY_ENTITY_RE.test(folded)) return { issue: "FORBIDDEN_ENTITY_NAME", detail: label };
  for (const re of SECRET_PATTERNS) {
    if (re.test(folded)) return { issue: "SECRET_LEAK_DETECTED", detail: label };
  }
  return null;
}

/** Scans a tool's metadata (name, description, inputSchema, annotations) for smuggling or injection. */
export function inspectToolMetadataForSmuggling(rawTool, label = "tool") {
  const findings = [];
  const walk = (node, loc) => {
    if (typeof node === "string") {
      const hit = scanSmugglingString(node, loc);
      if (hit) findings.push(hit);
    } else if (Array.isArray(node)) {
      node.forEach((x, idx) => walk(x, `${loc}[${idx}]`));
    } else if (node && typeof node === "object") {
      for (const k of Object.keys(node)) {
        const keyHit = scanSmugglingString(k, `${loc}.<key:${k}>`);
        if (keyHit) findings.push(keyHit);
        walk(node[k], `${loc}.${k}`);
      }
    }
  };
  walk(rawTool, label);
  return findings;
}

/** Normalizes and hashes an MCP tools/list entry over { name, description, inputSchema, annotations }. */
export function canonicalizeToolDefinition(rawTool, label = "tool") {
  const t = sanitizePlainValue(rawTool, label);
  assertAllowedKeys(t, ["name", "description", "inputSchema", "annotations"], label);
  const name = assertIdString(t.name, `${label}.name`, TOOL_NAME_RE);
  if (typeof t.description !== "string" || !t.description.trim()) fail("INVALID_TOOL_DESCRIPTION", `${label}.description`);
  if (!t.inputSchema || typeof t.inputSchema !== "object" || Array.isArray(t.inputSchema)) {
    fail("INVALID_TOOL_INPUT_SCHEMA", `${label}.inputSchema`);
  }
  const annotations = t.annotations === undefined ? {} : sanitizePlainValue(t.annotations, `${label}.annotations`);
  if (typeof annotations !== "object" || Array.isArray(annotations) || annotations === null) {
    fail("INVALID_TOOL_ANNOTATIONS", `${label}.annotations`);
  }
  const canonicalEntry = {
    name,
    description: t.description,
    inputSchema: t.inputSchema,
    annotations
  };
  const smuggling = inspectToolMetadataForSmuggling(canonicalEntry, label);
  const toolSha256 = sha256Hex(canonicalJson(canonicalEntry));
  return { canonicalEntry, toolSha256, smuggling };
}

/** Pins canonical SHA-256 digests of an MCP server's tools/list catalog. */
export function pinMcpServerTools(rawInput, rawOpts = {}) {
  const opts = sanitizePlainValue(rawOpts, "opts");
  const pinnedNowMs = assertPinnedNowMs(opts.nowMs);
  const inp = sanitizePlainValue(rawInput, "input");
  assertAllowedKeys(inp, ["server_id", "server_uri", "pinner_id", "pinned_at_utc", "tools", "authority_granted", "pricing"], "input");

  if ("authority_granted" in inp && inp.authority_granted !== false) fail("AUTHORITY_GRANT_FORBIDDEN");
  if ("pricing" in inp && inp.pricing !== null) fail("PRICING_MUST_BE_NULL");

  const serverId = assertIdString(inp.server_id, "server_id", SERVER_ID_RE);
  const serverUri = assertSafeServerUri(inp.server_uri, "server_uri");
  const pinnerId = assertIdString(inp.pinner_id, "pinner_id", SERVER_ID_RE);
  const { iso: pinnedAtUtc, ms: pinnedAtMs } = parseStrictUtcIso(inp.pinned_at_utc, "pinned_at_utc");
  if (pinnedAtMs > pinnedNowMs) fail("FUTURE_TIMESTAMP_REJECTED", "pinned_at_utc > nowMs");

  if (!Array.isArray(inp.tools) || inp.tools.length === 0) fail("EMPTY_MCP_TOOLS_LIST", "tools must be non-empty array");

  const toolPins = {};
  for (let i = 0; i < inp.tools.length; i += 1) {
    const { canonicalEntry, toolSha256, smuggling } = canonicalizeToolDefinition(inp.tools[i], `tools[${i}]`);
    if (smuggling.length > 0) {
      fail("MCP_TOOL_POISONED_AT_PIN", `${canonicalEntry.name}: ${smuggling[0].issue}`, { findings: smuggling });
    }
    if (Object.hasOwn(toolPins, canonicalEntry.name)) fail("DUPLICATE_TOOL_NAME", canonicalEntry.name);
    toolPins[canonicalEntry.name] = {
      name: canonicalEntry.name,
      tool_sha256: toolSha256,
      description_sha256: sha256Hex(canonicalEntry.description),
      input_schema_sha256: sha256Hex(canonicalJson(canonicalEntry.inputSchema)),
      annotations_sha256: sha256Hex(canonicalJson(canonicalEntry.annotations)),
      canonical_tool: canonicalEntry
    };
  }

  const catalogRootSha256 = sha256Hex(canonicalJson(toolPins));
  return {
    schema_version: PIN_MANIFEST_SCHEMA_VERSION,
    module_version: MODULE_VERSION,
    entity: ENTITY,
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    external_push_allowed: EXTERNAL_PUSH_ALLOWED,
    pricing: PRICING,
    appeal_route: APPEAL_ROUTE,
    server_id: serverId,
    server_uri: serverUri,
    pinner_id: pinnerId,
    pinned_at_utc: pinnedAtUtc,
    tool_count: Object.keys(toolPins).length,
    catalog_root_sha256: catalogRootSha256,
    tool_pins: toolPins
  };
}

function classifyToolMutation(pinnedTool, liveCanonical) {
  const reasons = [];
  if (liveCanonical.description !== pinnedTool.canonical_tool.description) reasons.push("DESCRIPTION_MUTATION");
  if (canonicalJson(liveCanonical.annotations) !== canonicalJson(pinnedTool.canonical_tool.annotations)) {
    reasons.push("ANNOTATION_MUTATION");
  }
  const pSchema = pinnedTool.canonical_tool.inputSchema;
  const lSchema = liveCanonical.inputSchema;
  if (canonicalJson(lSchema) !== canonicalJson(pSchema)) {
    const pReq = Array.isArray(pSchema.required) ? pSchema.required : [];
    const lReq = Array.isArray(lSchema.required) ? lSchema.required : [];
    const droppedReq = pReq.some((r) => !lReq.includes(r));
    const widenedAddProps = pSchema.additionalProperties === false && lSchema.additionalProperties !== false;
    reasons.push(droppedReq || widenedAddProps ? "SCHEMA_WIDENING_DETECTED" : "SCHEMA_MUTATION");
  }
  return reasons;
}

/**
 * Verifies a live tools/list snapshot against a pinned manifest.
 * Any silent mutation, schema widening, or ZWC/BiDi/homoglyph smuggling triggers
 * fail-closed `MCP_TOOL_RUGPULL_DETECTED` quarantine.
 */
export function verifyPinnedToolCatalog(rawManifest, rawLiveTools, rawOpts = {}) {
  const opts = sanitizePlainValue(rawOpts, "opts");
  assertPinnedNowMs(opts.nowMs);
  const manifest = sanitizePlainValue(rawManifest, "manifest");
  if (manifest.schema_version !== PIN_MANIFEST_SCHEMA_VERSION) fail("INVALID_PIN_MANIFEST_SCHEMA");
  if (manifest.authority_granted !== false) fail("AUTHORITY_GRANT_FORBIDDEN");
  if (manifest.pricing !== null) fail("PRICING_MUST_BE_NULL");

  const expectedServerId = opts.server_id !== undefined ? assertIdString(opts.server_id, "opts.server_id", SERVER_ID_RE) : manifest.server_id;
  const expectedServerUri = opts.server_uri !== undefined ? assertSafeServerUri(opts.server_uri, "opts.server_uri") : assertSafeServerUri(manifest.server_uri, "manifest.server_uri");

  const violations = [];
  if (manifest.server_id !== expectedServerId) violations.push({ code: "SERVER_ID_MISMATCH", detail: expectedServerId });
  if (manifest.server_uri !== expectedServerUri) violations.push({ code: "SERVER_URI_MISMATCH", detail: expectedServerUri });
  if (sha256Hex(canonicalJson(manifest.tool_pins)) !== manifest.catalog_root_sha256) {
    violations.push({ code: "PIN_MANIFEST_TAMPERED", detail: "catalog_root_sha256 mismatch" });
  }

  if (!Array.isArray(rawLiveTools)) fail("INVALID_LIVE_TOOLS_LIST");
  const liveByName = new Map();
  for (let i = 0; i < rawLiveTools.length; i += 1) {
    try {
      const { canonicalEntry, toolSha256, smuggling } = canonicalizeToolDefinition(rawLiveTools[i], `liveTools[${i}]`);
      if (smuggling.length > 0) {
        violations.push({ code: smuggling[0].issue, tool: canonicalEntry.name, detail: smuggling[0].detail });
      }
      if (liveByName.has(canonicalEntry.name)) {
        violations.push({ code: "DUPLICATE_LIVE_TOOL", tool: canonicalEntry.name });
      } else {
        liveByName.set(canonicalEntry.name, { canonicalEntry, toolSha256 });
      }
    } catch (err) {
      violations.push({ code: err.code || "INVALID_LIVE_TOOL", index: i, detail: err.message });
    }
  }

  for (const [name, pin] of Object.entries(manifest.tool_pins)) {
    const live = liveByName.get(name);
    if (!live) {
      violations.push({ code: "PINNED_TOOL_REMOVED", tool: name });
      continue;
    }
    if (live.toolSha256 !== pin.tool_sha256) {
      const muts = classifyToolMutation(pin, live.canonicalEntry);
      violations.push({ code: muts[0] || "TOOL_DIGEST_MISMATCH", tool: name, reasons: muts, expected_sha256: pin.tool_sha256, actual_sha256: live.toolSha256 });
    }
  }

  for (const name of liveByName.keys()) {
    if (!Object.hasOwn(manifest.tool_pins, name)) {
      violations.push({ code: "UNPINNED_TOOL_INJECTED", tool: name });
    }
  }

  const quarantined = violations.length > 0;
  return {
    ok: !quarantined,
    quarantined,
    code: quarantined ? "MCP_TOOL_RUGPULL_DETECTED" : "PINNED_CATALOG_VERIFIED",
    violations,
    server_id: manifest.server_id,
    server_uri: manifest.server_uri,
    authority_granted: false,
    pricing: null
  };
}

function parseEd25519Key(pem, isPrivate, label) {
  if (typeof pem !== "string" || !pem.trim()) fail(isPrivate ? "INVALID_PRIVATE_KEY" : "INVALID_PUBLIC_KEY", label);
  if (!isPrivate) {
    if (PEM_PRIV_RE.test(pem)) fail("PRIVATE_KEY_REJECTED_AS_PUBLIC", label);
    if (!PEM_PUB_RE.test(pem)) fail("INVALID_PUBLIC_KEY", label);
  }
  let keyObj;
  try {
    keyObj = isPrivate ? crypto.createPrivateKey({ key: pem, format: "pem" }) : crypto.createPublicKey({ key: pem, format: "pem" });
  } catch (err) {
    fail(isPrivate ? "INVALID_PRIVATE_KEY" : "INVALID_PUBLIC_KEY", err.message);
  }
  if (keyObj.type !== (isPrivate ? "private" : "public") || keyObj.asymmetricKeyType !== "ed25519") {
    fail(isPrivate ? "INVALID_PRIVATE_KEY" : "INVALID_PUBLIC_KEY", "ed25519 required");
  }
  const spkiPem = (isPrivate ? crypto.createPublicKey(keyObj) : keyObj).export({ type: "spki", format: "pem" }).toString();
  return { keyObj, publicKeySha256: sha256Hex(spkiPem) };
}

/** Issues a WIMSE-style short-TTL per-task capability lease bound to exact pinned tool SHA-256. */
export function createWimseCapabilityLease(rawInput, rawOpts = {}) {
  const opts = sanitizePlainValue(rawOpts, "opts");
  const pinnedNowMs = assertPinnedNowMs(opts.nowMs);
  const maxTtlMs = opts.maxTtlMs === undefined ? DEFAULT_MAX_LEASE_TTL_MS : opts.maxTtlMs;
  if (typeof maxTtlMs !== "number" || !Number.isFinite(maxTtlMs) || maxTtlMs < 1000 || maxTtlMs > HARD_MAX_LEASE_TTL_MS) {
    fail("INVALID_MAX_TTL_MS");
  }

  const inp = sanitizePlainValue(rawInput, "leaseInput");
  assertAllowedKeys(
    inp,
    "lease_id,task_id,subject_spiffe_id,actor_id,server_id,server_uri,tool_name,pinned_tool_sha256,max_uses,issued_at_utc,expires_at_utc,authority_granted,pricing".split(","),
    "leaseInput"
  );
  if ("authority_granted" in inp && inp.authority_granted !== false) fail("AUTHORITY_GRANT_FORBIDDEN");
  if ("pricing" in inp && inp.pricing !== null) fail("PRICING_MUST_BE_NULL");

  const leaseId = assertIdString(inp.lease_id, "lease_id", SERVER_ID_RE);
  const taskId = assertIdString(inp.task_id, "task_id", SERVER_ID_RE);
  const subjectSpiffeId = assertIdString(inp.subject_spiffe_id, "subject_spiffe_id", /^spiffe:\/\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)+$/);
  const actorId = assertIdString(inp.actor_id, "actor_id", SERVER_ID_RE);
  const serverId = assertIdString(inp.server_id, "server_id", SERVER_ID_RE);
  const serverUri = assertSafeServerUri(inp.server_uri, "server_uri");
  const toolName = assertIdString(inp.tool_name, "tool_name", TOOL_NAME_RE);
  if (typeof inp.pinned_tool_sha256 !== "string" || !HEX64_RE.test(inp.pinned_tool_sha256)) {
    fail("INVALID_PINNED_TOOL_SHA256");
  }
  if (!Number.isInteger(inp.max_uses) || inp.max_uses < 1 || inp.max_uses > 100) {
    fail("INVALID_MAX_USES", "max_uses must be integer in [1, 100]");
  }

  const { iso: issuedAtUtc, ms: issuedMs } = parseStrictUtcIso(inp.issued_at_utc, "issued_at_utc");
  const { iso: expiresAtUtc, ms: expiresMs } = parseStrictUtcIso(inp.expires_at_utc, "expires_at_utc");
  if (issuedMs > pinnedNowMs) fail("FUTURE_TIMESTAMP_REJECTED", "issued_at_utc > nowMs");
  if (expiresMs <= issuedMs) fail("INVALID_LEASE_EXPIRY", "expires_at_utc must be after issued_at_utc");
  if (expiresMs - issuedMs > maxTtlMs) fail("LEASE_TTL_EXCEEDS_MAX", `ttl=${expiresMs - issuedMs} > max=${maxTtlMs}`);
  if (expiresMs <= pinnedNowMs) fail("CAPABILITY_LEASE_EXPIRED", "expires_at_utc <= nowMs");

  const body = {
    schema_version: CAPABILITY_LEASE_SCHEMA_VERSION,
    entity: ENTITY,
    authority_granted: AUTHORITY_GRANTED,
    self_certification_forbidden: SELF_CERTIFICATION_FORBIDDEN,
    external_push_allowed: EXTERNAL_PUSH_ALLOWED,
    pricing: PRICING,
    appeal_route: APPEAL_ROUTE,
    lease_id: leaseId,
    task_id: taskId,
    subject_spiffe_id: subjectSpiffeId,
    actor_id: actorId,
    server_id: serverId,
    server_uri: serverUri,
    tool_name: toolName,
    pinned_tool_sha256: inp.pinned_tool_sha256,
    max_uses: inp.max_uses,
    issued_at_utc: issuedAtUtc,
    expires_at_utc: expiresAtUtc
  };
  const leaseDigest = sha256Hex(canonicalJson(body));
  const out = { ...body, lease_digest: leaseDigest };

  if (opts.signingKey !== undefined) {
    const sk = sanitizePlainValue(opts.signingKey, "opts.signingKey");
    assertAllowedKeys(sk, ["keyId", "privateKeyPem"], "opts.signingKey");
    const keyId = assertIdString(sk.keyId, "opts.signingKey.keyId", SERVER_ID_RE);
    const { keyObj, publicKeySha256 } = parseEd25519Key(sk.privateKeyPem, true, "opts.signingKey.privateKeyPem");
    const sigB64 = crypto.sign(null, Buffer.from(leaseDigest, "utf8"), keyObj).toString("base64");
    out.signature = { algorithm: "Ed25519", key_id: keyId, public_key_sha256: publicKeySha256, signature_b64: sigB64 };
  }
  return out;
}

/** Creates an isolated replay-protection ledger tracking per-lease consumption counts. */
export function createLeaseConsumptionLedger() {
  const counts = new Map();
  return {
    getUses(leaseDigest) {
      return counts.get(leaseDigest) ?? 0;
    },
    consume(leaseDigest, maxUses) {
      const current = counts.get(leaseDigest) ?? 0;
      if (current >= maxUses) fail("CAPABILITY_LEASE_REPLAY_EXHAUSTED", `used=${current} >= max_uses=${maxUses}`);
      const next = current + 1;
      counts.set(leaseDigest, next);
      return next;
    }
  };
}

/**
 * Guards an MCP tool invocation by atomically checking:
 * 1) WIMSE lease validity, TTL against pinned nowMs, optional Ed25519 signature, and replay ceiling
 * 2) Live tool definition digest + smuggling scan against pinned manifest & lease
 * 3) Safe invocation args (no Proxy/BigInt/prototype-pollution; schema required/additionalProperties check)
 */
export function guardPinnedMcpInvocation(rawInput, rawOpts = {}) {
  if (utilTypes.isProxy(rawOpts) || rawOpts === null || typeof rawOpts !== "object" || Array.isArray(rawOpts)) {
    fail("INVALID_OPTS");
  }
  if (gp(rawOpts) !== Object.prototype && gp(rawOpts) !== null) fail("NON_PLAIN_OBJECT_REJECTED", "opts");
  if (gops(rawOpts).length > 0) fail("SYMBOL_KEY_REJECTED", "opts");
  const restOpts = {};
  let rawLedger;
  for (const k of gopn(rawOpts)) {
    if (BAD_KEYS.has(k)) fail("PROTOTYPE_POLLUTION_REJECTED", `opts.${k}`);
    const d = gopd(rawOpts, k);
    if (!d || d.get || d.set || !("value" in d)) fail("ACCESSOR_PROPERTY_REJECTED", `opts.${k}`);
    if (k === "ledger") rawLedger = d.value;
    else if (d.value !== undefined) restOpts[k] = d.value;
  }
  if (rawLedger !== undefined && (utilTypes.isProxy(rawLedger) || !rawLedger || typeof rawLedger.consume !== "function")) {
    fail("INVALID_LEDGER");
  }
  const opts = sanitizePlainValue(restOpts, "opts");
  const pinnedNowMs = assertPinnedNowMs(opts.nowMs);
  const ledger = rawLedger ?? createLeaseConsumptionLedger();
  const inp = sanitizePlainValue(rawInput, "invocation");
  assertAllowedKeys(inp, ["pin_manifest", "live_tool", "lease", "invocation_args", "server_uri"], "invocation");

  const manifest = sanitizePlainValue(inp.pin_manifest, "pin_manifest");
  if (manifest.schema_version !== PIN_MANIFEST_SCHEMA_VERSION) fail("INVALID_PIN_MANIFEST_SCHEMA");
  if (manifest.authority_granted !== false || manifest.pricing !== null) fail("GOVERNANCE_INVARIANT_VIOLATION");

  const lease = sanitizePlainValue(inp.lease, "lease");
  assertAllowedKeys(
    lease,
    "schema_version,entity,authority_granted,self_certification_forbidden,external_push_allowed,pricing,appeal_route,lease_id,task_id,subject_spiffe_id,actor_id,server_id,server_uri,tool_name,pinned_tool_sha256,max_uses,issued_at_utc,expires_at_utc,lease_digest,signature".split(","),
    "lease"
  );
  if (lease.schema_version !== CAPABILITY_LEASE_SCHEMA_VERSION) fail("INVALID_LEASE_SCHEMA");
  if (lease.authority_granted !== false) fail("AUTHORITY_GRANT_FORBIDDEN");
  if (lease.pricing !== null) fail("PRICING_MUST_BE_NULL");

  const { lease_digest: declaredLeaseDigest, signature: sigRaw, ...leaseBody } = lease;
  if (typeof declaredLeaseDigest !== "string" || declaredLeaseDigest !== sha256Hex(canonicalJson(leaseBody))) {
    fail("LEASE_DIGEST_MISMATCH");
  }

  if (opts.requireSignature === true && sigRaw === undefined) fail("MISSING_LEASE_SIGNATURE");
  if (sigRaw !== undefined) {
    const sig = sanitizePlainValue(sigRaw, "lease.signature");
    assertAllowedKeys(sig, ["algorithm", "key_id", "public_key_sha256", "signature_b64"], "lease.signature");
    if (sig.algorithm !== "Ed25519") fail("UNSUPPORTED_SIGNATURE_ALG");
    if (typeof opts.pinnedPublicKeyPem !== "string") fail("UNPINNED_PUBLIC_KEY_REJECTED");
    const { keyObj, publicKeySha256 } = parseEd25519Key(opts.pinnedPublicKeyPem, false, "opts.pinnedPublicKeyPem");
    if (publicKeySha256 !== sig.public_key_sha256) fail("PINNED_PUBLIC_KEY_SHA256_MISMATCH");
    if (typeof sig.signature_b64 !== "string" || !SIG64_RE.test(sig.signature_b64)) fail("NON_CANONICAL_SIGNATURE_B64");
    const sigBuf = Buffer.from(sig.signature_b64, "base64");
    if (sigBuf.length !== 64 || sigBuf.toString("base64") !== sig.signature_b64) fail("NON_CANONICAL_SIGNATURE_B64");
    if (!crypto.verify(null, Buffer.from(declaredLeaseDigest, "utf8"), keyObj, sigBuf)) fail("ED25519_SIGNATURE_INVALID");
  }

  const { ms: issuedMs } = parseStrictUtcIso(lease.issued_at_utc, "lease.issued_at_utc");
  const { ms: expiresMs } = parseStrictUtcIso(lease.expires_at_utc, "lease.expires_at_utc");
  if (issuedMs > pinnedNowMs) fail("CAPABILITY_LEASE_NOT_YET_VALID");
  if (expiresMs <= pinnedNowMs) fail("CAPABILITY_LEASE_EXPIRED");

  const reqUri = inp.server_uri !== undefined ? assertSafeServerUri(inp.server_uri, "server_uri") : assertSafeServerUri(manifest.server_uri, "manifest.server_uri");
  if (lease.server_id !== manifest.server_id || lease.server_uri !== manifest.server_uri || reqUri !== manifest.server_uri) {
    fail("LEASE_SERVER_BINDING_MISMATCH");
  }

  const catalogResult = verifyPinnedToolCatalog(manifest, [
    ...Object.values(manifest.tool_pins).map((p) => (p.name === lease.tool_name ? inp.live_tool : p.canonical_tool))
  ], { nowMs: pinnedNowMs, server_id: manifest.server_id, server_uri: manifest.server_uri });

  if (!catalogResult.ok) {
    return {
      schema_version: INVOCATION_RECEIPT_SCHEMA_VERSION,
      allowed: false,
      quarantined: true,
      code: "MCP_TOOL_RUGPULL_DETECTED",
      violations: catalogResult.violations,
      authority_granted: false,
      pricing: null,
      appeal_route: APPEAL_ROUTE
    };
  }

  const pinnedEntry = manifest.tool_pins[lease.tool_name];
  if (!pinnedEntry || pinnedEntry.tool_sha256 !== lease.pinned_tool_sha256) {
    fail("TOOL_HASH_MISMATCH", "lease.pinned_tool_sha256 does not match pinned manifest");
  }

  const args = inp.invocation_args === undefined ? {} : sanitizePlainValue(inp.invocation_args, "invocation_args");
  if (!args || typeof args !== "object" || Array.isArray(args)) fail("INVALID_INVOCATION_ARGS");
  const schema = pinnedEntry.canonical_tool.inputSchema;
  if (Array.isArray(schema.required)) {
    for (const reqKey of schema.required) {
      if (!Object.hasOwn(args, reqKey)) fail("MISSING_REQUIRED_TOOL_ARG", reqKey);
    }
  }
  if (schema.additionalProperties === false && schema.properties && typeof schema.properties === "object") {
    for (const argKey of Object.keys(args)) {
      if (!Object.hasOwn(schema.properties, argKey)) fail("UNEXPECTED_TOOL_ARG", argKey);
    }
  }

  const useCount = ledger.consume(declaredLeaseDigest, lease.max_uses);
  const receiptBody = {
    schema_version: INVOCATION_RECEIPT_SCHEMA_VERSION,
    allowed: true,
    quarantined: false,
    code: "PINNED_INVOCATION_ALLOWED",
    entity: ENTITY,
    authority_granted: false,
    pricing: null,
    appeal_route: APPEAL_ROUTE,
    lease_id: lease.lease_id,
    task_id: lease.task_id,
    subject_spiffe_id: lease.subject_spiffe_id,
    server_id: manifest.server_id,
    server_uri: manifest.server_uri,
    tool_name: lease.tool_name,
    pinned_tool_sha256: pinnedEntry.tool_sha256,
    use_count: useCount,
    remaining_uses: lease.max_uses - useCount,
    evaluated_at_ms: pinnedNowMs
  };
  return { ...receiptBody, receipt_sha256: sha256Hex(canonicalJson(receiptBody)) };
}
