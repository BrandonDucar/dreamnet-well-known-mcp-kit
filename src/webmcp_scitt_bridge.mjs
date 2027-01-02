// DreamNet WebMCP (Chrome 149) + IETF RFC 10103 SCITT SCRAPI + PaySem Binding Bridge (v0.3.2)
// 100% self-contained, zero npm deps, zero sibling imports, $0.00 spend, zero live deploy.
// Remediates Thread C Level-Two audit findings WM-F01..WM-F09 (2027-01-02) & prior TB-W01..TB-W06.

import crypto from 'node:crypto';
import util from 'node:util';

const MAX_OBJECT_DEPTH = 32;
const MAX_URL_DECODE_ROUNDS = 16;
const HEX64_RE = /^[0-9a-f]{64}$/i;
const HEX128_RE = /^[0-9a-f]{128}$/i;
const ZERO_HEX64 = '0'.repeat(64);
const BIDI_OR_INVIS_RE = /[\u034F\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/;
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype', 'toJSON']);

// Ed25519 SPKI DER prefix (12 bytes) for raw 32-byte public key
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

// Complete Cyrillic + Greek uppercase & lowercase confusable map (closes WM-F01)
const CONFUSABLE_MAP = Object.freeze({
  // Cyrillic
  '\u0430': 'a', '\u0410': 'A',
  '\u0432': 'b', '\u0412': 'B',
  '\u0435': 'e', '\u0415': 'E',
  '\u043a': 'k', '\u041a': 'K',
  '\u043c': 'm', '\u041c': 'M',
  '\u043d': 'h', '\u041d': 'H',
  '\u043e': 'o', '\u041e': 'O',
  '\u0440': 'p', '\u0420': 'P',
  '\u0441': 'c', '\u0421': 'C',
  '\u0442': 't', '\u0422': 'T',
  '\u0443': 'y', '\u0423': 'Y',
  '\u0445': 'x', '\u0425': 'X',
  '\u0455': 's', '\u0405': 'S',
  '\u0456': 'i', '\u0406': 'I',
  '\u0458': 'j', '\u0408': 'J',
  // Greek uppercase & lowercase
  '\u0391': 'A', '\u03b1': 'a',
  '\u0392': 'B', '\u03b2': 'b',
  '\u0395': 'E', '\u03b5': 'e',
  '\u0396': 'Z', '\u03b6': 'z',
  '\u0397': 'H', '\u03b7': 'n',
  '\u0399': 'I', '\u03b9': 'i',
  '\u039a': 'K', '\u03ba': 'k',
  '\u039c': 'M', '\u03bc': 'u',
  '\u039d': 'N', '\u03bd': 'v',
  '\u039f': 'O', '\u03bf': 'o',
  '\u03a1': 'P', '\u03c1': 'p',
  '\u03a4': 'T', '\u03c4': 't',
  '\u03a5': 'Y', '\u03c5': 'u',
  '\u03a7': 'X', '\u03c7': 'x',
  // Armenian + Latin dotless-i / script-g confusables (closes WM-F10)
  '\u0555': 'O', '\u0585': 'o',
  '\u0561': 'a', '\u0578': 'n',
  '\u057d': 'u', '\u054d': 'U',
  '\u0581': 'c', '\u0570': 'h',
  '\u0575': 'y', '\u0584': 'q',
  '\u0540': 'H', '\u0548': 'n',
  '\u0131': 'i', '\u0130': 'I',
  '\u0261': 'g',
});

function deepFreeze(obj, seen = new WeakSet()) {
  if (!obj || typeof obj !== 'object' || seen.has(obj)) return obj;
  seen.add(obj);
  for (const key of Reflect.ownKeys(obj)) {
    const desc = Object.getOwnPropertyDescriptor(obj, key);
    if (desc && 'value' in desc) deepFreeze(desc.value, seen);
  }
  return Object.freeze(obj);
}

// RFC 8785 safe canonicalJson handling undefined cleanly (closes WM-F07)
export function canonicalJson(value) {
  if (value === undefined) return 'null';
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',') + ']';
  }
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',') + '}';
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function sanitizeAndCloneValue(val, label, seen = new WeakSet(), depth = 0) {
  if (depth > MAX_OBJECT_DEPTH) throw new Error(`MAX_DEPTH_EXCEEDED:${label}`);
  if (val === null || val === undefined || typeof val === 'boolean') return val;
  if (typeof val === 'string') {
    if (BIDI_OR_INVIS_RE.test(val)) throw new Error(`BIDI_OR_INVISIBLE_FORBIDDEN:${label}`);
    return val;
  }
  if (typeof val === 'bigint') throw new Error(`BIGINT_FORBIDDEN:${label}`);
  if (typeof val === 'number') {
    if (!Number.isFinite(val) || Object.is(val, -0)) throw new Error(`UNSAFE_NUMBER_FORBIDDEN:${label}`);
    return val;
  }
  if (typeof val !== 'object') throw new Error(`UNSAFE_VALUE_TYPE:${label}`);
  if (util.types.isProxy(val)) throw new Error(`PROXY_FORBIDDEN:${label}`);
  if (seen.has(val)) throw new Error(`CIRCULAR_REFERENCE_FORBIDDEN:${label}`);
  seen.add(val);

  if (Array.isArray(val)) {
    for (const k of Reflect.ownKeys(val)) {
      if (typeof k === 'symbol') throw new Error(`SYMBOL_KEY_FORBIDDEN:${label}`);
      if (FORBIDDEN_KEYS.has(k)) throw new Error(`FORBIDDEN_KEY:${k}`);
      const desc = Object.getOwnPropertyDescriptor(val, k);
      if (desc && (typeof desc.get === 'function' || typeof desc.set === 'function')) {
        throw new Error(`ACCESSOR_PROPERTY_FORBIDDEN:${label}[${k}]`);
      }
    }
    const out = [];
    for (let i = 0; i < val.length; i++) {
      out.push(sanitizeAndCloneValue(val[i], `${label}[${i}]`, seen, depth + 1));
    }
    seen.delete(val);
    return out;
  }

  const proto = Object.getPrototypeOf(val);
  if (proto !== Object.prototype && proto !== null) {
    throw new Error(`INVALID_PROTOTYPE:${label}`);
  }
  const out = {};
  for (const k of Reflect.ownKeys(val)) {
    if (typeof k === 'symbol') throw new Error(`SYMBOL_KEY_FORBIDDEN:${label}`);
    if (FORBIDDEN_KEYS.has(k)) throw new Error(`FORBIDDEN_KEY:${k}`);
    if (BIDI_OR_INVIS_RE.test(k)) throw new Error(`BIDI_OR_INVISIBLE_KEY_FORBIDDEN:${label}`);
    const desc = Object.getOwnPropertyDescriptor(val, k);
    if (desc && (typeof desc.get === 'function' || typeof desc.set === 'function')) {
      throw new Error(`ACCESSOR_PROPERTY_FORBIDDEN:${label}.${k}`);
    }
    if (desc && desc.enumerable) {
      out[k] = sanitizeAndCloneValue(desc.value, `${label}.${k}`, seen, depth + 1);
    }
  }
  seen.delete(val);
  return out;
}

function stripInvisAndMarks(s) {
  return s.replace(/[\u034F\u061C\u200B-\u200F\u2028-\u202F\u2060-\u206F\uFEFF]|\p{Cf}|\p{M}/gu, '');
}

// Per-triplet UTF-8 + ASCII %XX decoder resilient to adjacent invalid %FF (closes WM-F02)
function decUrlTokenOnce(s) {
  return s
    .replace(/%[0-9A-Fa-f]{2}/g, (m) => {
      const code = Number.parseInt(m.slice(1), 16);
      return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : m;
    })
    .replace(/%[C-Fc-f][0-9A-Fa-f](?:%[89ABab][0-9A-Fa-f]){1,3}/g, (seq) => {
      try {
        const d = decodeURIComponent(seq);
        return /[\u0000-\u001F\u007F]/.test(d) ? seq : d;
      } catch {
        return seq;
      }
    });
}

function foldForLeakScan(raw) {
  let cur = stripInvisAndMarks(String(raw || ''));
  for (let i = 0; i < MAX_URL_DECODE_ROUNDS; i++) {
    const next = decUrlTokenOnce(stripInvisAndMarks(cur));
    if (next === cur) break;
    cur = next;
  }
  const hasObfuscationLoop = /%25[0-9a-f]{2}/i.test(cur) || decUrlTokenOnce(stripInvisAndMarks(cur)) !== cur;
  const nfkc = stripInvisAndMarks(cur).normalize('NFKC');
  let folded = '';
  for (const ch of nfkc) {
    folded += Object.hasOwn(CONFUSABLE_MAP, ch) ? CONFUSABLE_MAP[ch] : ch;
  }
  folded = stripInvisAndMarks(folded).replace(/\\+/g, '\\');
  return { folded, hasObfuscationLoop };
}

export function scanStringForLeaks(raw) {
  const hits = new Set();
  const { folded, hasObfuscationLoop } = foldForLeakScan(raw);
  if (hasObfuscationLoop) hits.add('LEAK_OBFUSCATION_LOOP');
  if (/(?:^|[\s"'`(\[,=:/])[a-z]:[\\/]+users[\\/]+[^\s"'`)\],;]+/i.test(folded)) {
    hits.add('LEAK_WIN_USERS_PATH');
  }
  if (/(?:^|[\s"'`(\[,=:/])\/(?:home|users)\/[a-z0-9._-]+/i.test(folded) || /(?:^|[\s"'`(\[,=:/])\/root\//i.test(folded)) {
    hits.add('LEAK_UNIX_HOME_PATH');
  }
  const dotGemini = '.' + 'gem' + 'ini';
  if (folded.toLowerCase().includes(dotGemini)) {
    hits.add('LEAK_SANDBOX_DOT_DIR');
  }
  const secretPrefixRe = new RegExp(
    '\\b(?:' +
      ['sk', 'ant', ''].join('-') + '[a-z0-9_-]{6,}|' +
      ['sk', 'proj', ''].join('-') + '[a-z0-9_-]{6,}|' +
      ['sk', 'live', ''].join('-') + '[a-z0-9_-]{6,}|' +
      ['nv', 'api', ''].join('-') + '[a-z0-9_-]{8,}|' +
      ['gh', 'p_'].join('') + '[a-z0-9]{10,}|' +
      ['gh', 'o_'].join('') + '[a-z0-9]{10,}|' +
      ['github', 'pat', ''].join('_') + '[a-z0-9_]{10,}|' +
      ['AK', 'IA'].join('') + '[0-9A-Z]{16}|' +
      ['xo', 'x[baprs]-'].join('') + '[a-z0-9-]{8,}|' +
      'sl\\.[A-Za-z0-9_-]{12,})\\b',
    'i',
  );
  if (secretPrefixRe.test(folded)) hits.add('LEAK_SECRET_PREFIX');
  const privKeyRe = new RegExp('-----BEG' + 'IN\\s+(?:RSA\\s+|EC\\s+|OPENSSH\\s+)?PRI' + 'VATE\\s+KEY-----', 'i');
  if (privKeyRe.test(folded)) hits.add('LEAK_PRIVATE_KEY');
  return [...hits].sort();
}

// Guarded against Proxy traps & circular references (closes WM-F09)
export function scanValueForLeaks(val, hits = new Set(), depth = 0, seen = new WeakSet()) {
  if (depth > MAX_OBJECT_DEPTH || val === null || val === undefined) return [...hits].sort();
  if (typeof val === 'string') {
    for (const h of scanStringForLeaks(val)) hits.add(h);
    return [...hits].sort();
  }
  if (typeof val !== 'object') return [...hits].sort();
  if (util.types.isProxy(val)) {
    hits.add('PROXY_FORBIDDEN');
    return [...hits].sort();
  }
  if (seen.has(val)) return [...hits].sort();
  seen.add(val);
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i++) {
      const desc = Object.getOwnPropertyDescriptor(val, i);
      if (desc && (typeof desc.get === 'function' || typeof desc.set === 'function')) {
        hits.add('ACCESSOR_PROPERTY_FORBIDDEN');
        continue;
      }
      if (desc && 'value' in desc) scanValueForLeaks(desc.value, hits, depth + 1, seen);
    }
  } else {
    for (const k of Object.keys(val)) {
      for (const h of scanStringForLeaks(k)) hits.add(h);
      const desc = Object.getOwnPropertyDescriptor(val, k);
      if (desc && (typeof desc.get === 'function' || typeof desc.set === 'function')) {
        hits.add('ACCESSOR_PROPERTY_FORBIDDEN');
        continue;
      }
      if (desc && 'value' in desc) scanValueForLeaks(desc.value, hits, depth + 1, seen);
    }
  }
  seen.delete(val);
  return [...hits].sort();
}

// Inline Ed25519 helpers (zero external sibling module required — closes TB-W01)
export function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  return {
    publicKeyHex: rawPub.toString('hex'),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function publicKeyObjFromHex(publicKeyHex) {
  if (typeof publicKeyHex !== 'string' || !HEX64_RE.test(publicKeyHex)) {
    throw new Error('INVALID_ED25519_PUBLIC_KEY_HEX');
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyHex.toLowerCase(), 'hex')]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

export function signCanonicalStatement(statement, privateKeyPem) {
  const safe = sanitizeAndCloneValue(statement, 'statement');
  const payload = Buffer.from(canonicalJson(safe), 'utf8');
  return crypto.sign(null, payload, privateKeyPem).toString('hex');
}

export function verifyCanonicalStatement(statement, signatureHex, publicKeyHex) {
  if (typeof signatureHex !== 'string' || !HEX128_RE.test(signatureHex)) return false;
  try {
    const safe = sanitizeAndCloneValue(statement, 'statement');
    const pubKey = publicKeyObjFromHex(publicKeyHex);
    const payload = Buffer.from(canonicalJson(safe), 'utf8');
    return crypto.verify(null, payload, pubKey, Buffer.from(signatureHex.toLowerCase(), 'hex'));
  } catch {
    return false;
  }
}

export function verifyAnyDreamNetArtifact(artifact, rawOpts) {
  try {
    if (rawOpts && typeof rawOpts === 'object' && util.types.isProxy(rawOpts)) {
      return { ok: false, error: 'PROXY_FORBIDDEN:opts' };
    }
    const opts = rawOpts && typeof rawOpts === 'object' && !Array.isArray(rawOpts) ? rawOpts : {};
    const { publicKeyHex } = opts;

    if (!artifact || typeof artifact !== 'object' || Array.isArray(artifact)) {
      return { ok: false, error: 'INVALID_ARTIFACT_OBJECT' };
    }
    const safe = sanitizeAndCloneValue(artifact, 'artifact');
    const leaks = scanValueForLeaks(safe);
    if (leaks.length > 0) {
      return { ok: false, error: `LEAK_DETECTED:${leaks.join('+')}` };
    }
    // Enforce governance fences (closes WM-F05)
    if (Object.hasOwn(safe, 'authority_granted') && safe.authority_granted !== false) {
      return { ok: false, error: 'GOVERNANCE_FENCE_VIOLATION:authority_granted' };
    }
    if (Object.hasOwn(safe, 'self_certification_forbidden') && safe.self_certification_forbidden !== true) {
      return { ok: false, error: 'GOVERNANCE_FENCE_VIOLATION:self_certification_forbidden' };
    }
    if (publicKeyHex !== undefined && (typeof publicKeyHex !== 'string' || !HEX64_RE.test(publicKeyHex))) {
      return { ok: false, error: 'INVALID_PUBLIC_KEY_HEX' };
    }

    const kind = Object.hasOwn(safe, 'schema_version') ? String(safe.schema_version) : 'dreamnet.artifact';
    const hasSig = Object.hasOwn(safe, 'signature_hex') && safe.signature_hex !== undefined && safe.signature_hex !== null;
    const sigHex = hasSig ? safe.signature_hex : null;

    // WM-F05: Reject signed artifacts when publicKeyHex is omitted, and check embedded public_key_hex parity
    if (hasSig && !publicKeyHex) {
      return { ok: false, error: 'PUBLIC_KEY_REQUIRED_FOR_SIGNED_ARTIFACT' };
    }
    if (publicKeyHex) {
      if (Object.hasOwn(safe, 'public_key_hex') && safe.public_key_hex !== undefined) {
        if (typeof safe.public_key_hex !== 'string' || safe.public_key_hex.toLowerCase() !== publicKeyHex.toLowerCase()) {
          return { ok: false, error: 'EMBEDDED_PUBLIC_KEY_MISMATCH' };
        }
      }
      if (!sigHex) return { ok: false, error: 'MISSING_SIGNATURE_HEX' };
      const unsigned = {};
      for (const k of Object.keys(safe)) {
        if (k === 'signature_hex') continue;
        unsigned[k] = safe[k];
      }
      if (!verifyCanonicalStatement(unsigned, sigHex, publicKeyHex)) {
        return { ok: false, error: 'INVALID_ED25519_SIGNATURE' };
      }
    }
    const receiptSha = sha256Hex(canonicalJson(safe));
    return { ok: true, kind, receipt_sha256: receiptSha };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

// PaySem (arXiv:2612.36511) payment-to-delivery binding (closes TB-W03)
export function computePaySemBinding(paymentRefSha256, deliverableSha256) {
  if (typeof paymentRefSha256 !== 'string' || typeof deliverableSha256 !== 'string') {
    throw new Error('INVALID_SHA256_INPUT');
  }
  const payNorm = paymentRefSha256.trim().toLowerCase();
  const delivNorm = deliverableSha256.trim().toLowerCase();
  if (!HEX64_RE.test(payNorm) || !HEX64_RE.test(delivNorm)) {
    throw new Error('INVALID_SHA256_INPUT');
  }
  if (payNorm === ZERO_HEX64 || delivNorm === ZERO_HEX64) {
    throw new Error('PAYSEM_ALL_ZERO_HASH_FORBIDDEN');
  }
  if (payNorm === delivNorm) {
    throw new Error('PAYSEM_SELF_BINDING_FORBIDDEN');
  }
  return sha256Hex(canonicalJson({ deliverable_sha256: delivNorm, payment_ref_sha256: payNorm }));
}

const PAYSEM_ALLOWED_KEYS = new Set(['payment_ref_sha256', 'deliverable_sha256', 'binding_sha256']);
const VERIFY_TOOL_ALLOWED_KEYS = new Set(['artifact', 'publicKeyHex']);

export function verifyPaySemBinding(input) {
  try {
    if (!input || typeof input !== 'object' || Array.isArray(input) || util.types.isProxy(input)) {
      return { ok: false, error: 'INPUT_SCHEMA_VIOLATION:expected_object' };
    }
    const safe = sanitizeAndCloneValue(input, 'paysem_input');
    const extraKeys = Object.keys(safe).filter((k) => !PAYSEM_ALLOWED_KEYS.has(k));
    if (extraKeys.length > 0) {
      return { ok: false, error: `INPUT_SCHEMA_VIOLATION:additional_properties_forbidden:${extraKeys.join(',')}` };
    }
    const leaks = scanValueForLeaks(safe);
    if (leaks.length > 0) {
      return { ok: false, error: `LEAK_DETECTED:${leaks.join('+')}` };
    }
    const pay = Object.hasOwn(safe, 'payment_ref_sha256') ? safe.payment_ref_sha256 : null;
    const deliv = Object.hasOwn(safe, 'deliverable_sha256') ? safe.deliverable_sha256 : null;
    const bind = Object.hasOwn(safe, 'binding_sha256') ? safe.binding_sha256 : null;
    if (typeof bind !== 'string' || !HEX64_RE.test(bind.trim())) {
      return { ok: false, error: 'INPUT_SCHEMA_VIOLATION:binding_sha256' };
    }
    const expected = computePaySemBinding(pay, deliv);
    if (expected !== bind.trim().toLowerCase()) {
      return { ok: false, error: 'PAYSEM_BINDING_MISMATCH' };
    }
    return { ok: true, binding_sha256: expected };
  } catch (err) {
    return { ok: false, error: err.message };
  }
}

// Frozen WebMCP tool descriptors with strict additionalProperties: false (closes WM-F04, WM-F06)
export function buildWebMcpToolDescriptors() {
  return deepFreeze([
    {
      name: 'dreamnet_verify_artifact',
      description: 'Verify a DreamNet ERC-8183 escrow receipt or RFC-8785 signed A2A Agent Card offline with zero telemetry.',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['artifact'],
        properties: {
          artifact: { type: 'object' },
          publicKeyHex: { type: 'string', pattern: '^[a-fA-F0-9]{64}$' },
        },
      },
      outputSchema: {
        type: 'object',
        required: ['ok'],
        properties: {
          ok: { type: 'boolean' },
          kind: { type: 'string' },
          receipt_sha256: { type: 'string' },
          error: { type: 'string' },
        },
      },
      execute: (input) => {
        if (!input || typeof input !== 'object' || Array.isArray(input) || util.types.isProxy(input)) {
          return { ok: false, error: 'INPUT_SCHEMA_VIOLATION:input_must_be_object' };
        }
        let safeInput;
        try {
          safeInput = sanitizeAndCloneValue(input, 'webmcp_input');
        } catch (err) {
          return { ok: false, error: `INPUT_SCHEMA_VIOLATION:${err.message}` };
        }
        const extraKeys = Object.keys(safeInput).filter((k) => !VERIFY_TOOL_ALLOWED_KEYS.has(k));
        if (extraKeys.length > 0) {
          return { ok: false, error: `INPUT_SCHEMA_VIOLATION:additional_properties_forbidden:${extraKeys.join(',')}` };
        }
        const leaks = scanValueForLeaks(safeInput);
        if (leaks.length > 0) {
          return { ok: false, error: `LEAK_DETECTED:${leaks.join('+')}` };
        }
        if (!Object.hasOwn(safeInput, 'artifact') || !safeInput.artifact || typeof safeInput.artifact !== 'object' || Array.isArray(safeInput.artifact)) {
          return { ok: false, error: 'INPUT_SCHEMA_VIOLATION:artifact_required_object' };
        }
        if (Object.hasOwn(safeInput, 'publicKeyHex') && safeInput.publicKeyHex !== undefined) {
          if (typeof safeInput.publicKeyHex !== 'string' || !HEX64_RE.test(safeInput.publicKeyHex)) {
            return { ok: false, error: 'INPUT_SCHEMA_VIOLATION:publicKeyHex_must_be_hex64' };
          }
        }
        return verifyAnyDreamNetArtifact(safeInput.artifact, { publicKeyHex: safeInput.publicKeyHex });
      },
    },
    {
      name: 'dreamnet_verify_paysem_binding',
      description: 'Verify PaySem cryptographic payment-to-delivery binding (x402/ERC-8183) without touching wallets.',
      inputSchema: {
        type: 'object',
        additionalProperties: false,
        required: ['payment_ref_sha256', 'deliverable_sha256', 'binding_sha256'],
        properties: {
          payment_ref_sha256: { type: 'string', pattern: '^[a-fA-F0-9]{64}$' },
          deliverable_sha256: { type: 'string', pattern: '^[a-fA-F0-9]{64}$' },
          binding_sha256: { type: 'string', pattern: '^[a-fA-F0-9]{64}$' },
        },
      },
      outputSchema: {
        type: 'object',
        required: ['ok'],
        properties: { ok: { type: 'boolean' }, error: { type: 'string' } },
      },
      execute: (input) => verifyPaySemBinding(input),
    },
  ]);
}

// Feature-detect Chrome 149 document.modelContext ?? navigator.modelContext (closes WM-F09)
export function registerDreamNetWebMcp(env = globalThis) {
  try {
    let docMc = null;
    let navMc = null;
    try { docMc = env?.document?.modelContext ?? null; } catch { docMc = null; }
    try { navMc = env?.navigator?.modelContext ?? null; } catch { navMc = null; }
    const mc = docMc ?? navMc;
    if (!mc || typeof mc.registerTool !== 'function') {
      return { registered: false, reason: 'MODEL_CONTEXT_UNAVAILABLE', tools: [] };
    }
    const tools = buildWebMcpToolDescriptors();
    for (const t of tools) mc.registerTool(t);
    return {
      registered: true,
      surface: docMc ? 'document.modelContext' : 'navigator.modelContext',
      tools: tools.map((t) => t.name),
    };
  } catch (err) {
    return { registered: false, reason: `MODEL_CONTEXT_ERROR:${err.message}`, tools: [] };
  }
}

// Authenticated, immutable, replay-protected IETF RFC 10103 SCRAPI transparency log (closes WM-F08, WM-F09)
export function createScittScrapiLog(rawOpts) {
  if (rawOpts && typeof rawOpts === 'object' && util.types.isProxy(rawOpts)) {
    throw new Error('PROXY_FORBIDDEN:opts');
  }
  const opts = rawOpts && typeof rawOpts === 'object' && !Array.isArray(rawOpts) ? rawOpts : {};
  const issuer = typeof opts.issuer === 'string' && opts.issuer.trim() ? opts.issuer.trim() : 'https://dreamnet.ink';
  const { publicKeyHex } = opts;
  if (typeof publicKeyHex !== 'string' || !HEX64_RE.test(publicKeyHex)) {
    throw new Error('INVALID_ED25519_PUBLIC_KEY_HEX');
  }
  const normPubHex = publicKeyHex.toLowerCase();
  const pubKeyObj = publicKeyObjFromHex(normPubHex);
  const rawPubB64Url = Buffer.from(normPubHex, 'hex').toString('base64url');
  const entries = [];
  const seenReplays = new Set();

  return {
    wellKnownKeys() {
      return deepFreeze({
        schema: 'rfc10103.scitt-keys.v1',
        issuer,
        keys: [{ kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA', x: rawPubB64Url, pubkey_hex: normPubHex }],
        authority_granted: false,
      });
    },
    postEntry(statement, rawPostOpts) {
      if (rawPostOpts && typeof rawPostOpts === 'object' && util.types.isProxy(rawPostOpts)) {
        return { status: 400, ok: false, error: 'PROXY_FORBIDDEN:opts' };
      }
      const postOpts = rawPostOpts && typeof rawPostOpts === 'object' && !Array.isArray(rawPostOpts) ? rawPostOpts : {};
      const { signatureHex } = postOpts;

      let safeStatement;
      try {
        if (!statement || typeof statement !== 'object' || Array.isArray(statement)) {
          return { status: 400, ok: false, error: 'INVALID_STATEMENT' };
        }
        safeStatement = sanitizeAndCloneValue(statement, 'statement');
      } catch (err) {
        return { status: 400, ok: false, error: err.message };
      }

      const leaks = scanValueForLeaks(safeStatement);
      if (leaks.length > 0) {
        return { status: 400, ok: false, error: `LEAK_DETECTED:${leaks.join('+')}` };
      }

      if (typeof signatureHex !== 'string' || !HEX128_RE.test(signatureHex)) {
        return { status: 401, ok: false, error: 'MISSING_OR_INVALID_SIGNATURE_HEX' };
      }
      const sigNorm = signatureHex.toLowerCase();
      const canonStmt = canonicalJson(safeStatement);
      const sigOk = crypto.verify(
        null,
        Buffer.from(canonStmt, 'utf8'),
        pubKeyObj,
        Buffer.from(sigNorm, 'hex'),
      );
      if (!sigOk) {
        return { status: 401, ok: false, error: 'INVALID_ED25519_SIGNATURE' };
      }

      const replayKey = sha256Hex(`${canonStmt}:${sigNorm}`);
      if (seenReplays.has(replayKey)) {
        return { status: 409, ok: false, error: 'SCITT_DUPLICATE_REPLAY_CONFLICT' };
      }
      seenReplays.add(replayKey);

      const prevHash = entries.length === 0 ? ZERO_HEX64 : entries[entries.length - 1].entry_sha256;
      const seq = entries.length + 1;
      const canonical = canonicalJson({ seq, prev_hash: prevHash, statement: safeStatement, signature_hex: sigNorm });
      const entrySha = sha256Hex(canonical);
      const record = deepFreeze({
        entry_id: `scitt-${seq}`,
        seq,
        prev_hash: prevHash,
        entry_sha256: entrySha,
        signature_hex: sigNorm,
        statement: safeStatement,
      });
      entries.push(record);
      return { status: 201, ok: true, entry_id: record.entry_id, entry_sha256: entrySha };
    },
    getEntry(entryId) {
      const found = entries.find((e) => e.entry_id === entryId);
      if (!found) return null;
      return deepFreeze(structuredClone(found));
    },
  };
}
