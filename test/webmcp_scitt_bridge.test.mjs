// Regression test suite for webmcp_scitt_bridge_v03_20261230.mjs v0.3.2 (WM-F01..WM-F09)
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canonicalJson,
  scanStringForLeaks,
  scanValueForLeaks,
  generateEd25519Keypair,
  signCanonicalStatement,
  verifyAnyDreamNetArtifact,
  computePaySemBinding,
  buildWebMcpToolDescriptors,
  registerDreamNetWebMcp,
  createScittScrapiLog,
} from '../src/webmcp_scitt_bridge.mjs';

test('WM-F01 & WM-F02: Greek uppercase/lowercase homoglyphs & adjacent %FF UTF-8 ZWC caught', () => {
  // Greek uppercase Omicron (\u039f) in /hOme/user
  assert.ok(scanStringForLeaks('/h\u039fme/alice').includes('LEAK_UNIX_HOME_PATH'));
  // Greek uppercase Alpha (\u0391) in AKIA key
  assert.ok(scanStringForLeaks('\u0391KIAIOSFODNN7EXAMPLE').includes('LEAK_SECRET_PREFIX'));
  // Adjacent invalid %FF beside %E2%80%8B ZWC in /home/bob
  assert.ok(scanStringForLeaks('/h%E2%80%8Bome/bob%E2%80%8B%FF').includes('LEAK_UNIX_HOME_PATH'));
});

test('WM-F03 & WM-F07: BiDi rejected, toJSON rejected, canonicalJson handles undefined cleanly', () => {
  const kp = generateEd25519Keypair();
  const log = createScittScrapiLog({ publicKeyHex: kp.publicKeyHex });
  assert.equal(log.postEntry({ note: 'spoof \u202e text' }, { signatureHex: 'a'.repeat(128) }).status, 400);
  assert.equal(log.postEntry({ toJSON: 'evil' }, { signatureHex: 'a'.repeat(128) }).status, 400);
  assert.equal(canonicalJson([undefined, 1]), '[null,1]');
  assert.equal(canonicalJson({ a: 1, b: undefined }), '{"a":1}');
});

test('WM-F04 & WM-F06: WebMCP tools freeze descriptors and block additionalProperties smuggling', () => {
  const tools = buildWebMcpToolDescriptors();
  assert.equal(Object.isFrozen(tools), true);
  assert.equal(Object.isFrozen(tools[0]), true);
  assert.equal(tools[0].inputSchema.additionalProperties, false);
  const res = tools[0].execute({ artifact: { ok: true }, smuggled: '/home/secretuser' });
  assert.equal(res.ok, false);
  assert.match(res.error, /additional_properties_forbidden/);
});

test('WM-F05: verifyAnyDreamNetArtifact blocks unsigned-check on signed artifact, key mismatch, and governance violations', () => {
  const kp1 = generateEd25519Keypair();
  const kp2 = generateEd25519Keypair();
  const r1 = verifyAnyDreamNetArtifact({ schema_version: 'x', signature_hex: 'deadbeef'.repeat(16) });
  assert.equal(r1.ok, false);
  assert.match(r1.error, /PUBLIC_KEY_REQUIRED_FOR_SIGNED_ARTIFACT/);
  const r2 = verifyAnyDreamNetArtifact({ schema_version: 'x', authority_granted: true });
  assert.equal(r2.ok, false);
  assert.match(r2.error, /GOVERNANCE_FENCE_VIOLATION/);
  const unsigned = { schema_version: 'x', public_key_hex: kp1.publicKeyHex, authority_granted: false };
  const sig = signCanonicalStatement(unsigned, kp1.privateKeyPem);
  const r3 = verifyAnyDreamNetArtifact({ ...unsigned, signature_hex: sig }, { publicKeyHex: kp2.publicKeyHex });
  assert.equal(r3.ok, false);
  assert.match(r3.error, /EMBEDDED_PUBLIC_KEY_MISMATCH/);
});

test('WM-F08 & WM-F09: SCITT blocks duplicate replay (409), null options, throwing DOM getter, and Proxy scan', () => {
  const kp = generateEd25519Keypair();
  const log = createScittScrapiLog({ publicKeyHex: kp.publicKeyHex });
  const stmt = { id: 'ev-1', authority_granted: false };
  const sig = signCanonicalStatement(stmt, kp.privateKeyPem);
  assert.equal(log.postEntry(stmt, { signatureHex: sig }).status, 201);
  assert.equal(log.postEntry(stmt, { signatureHex: sig }).status, 409);
  assert.equal(log.postEntry(stmt, null).status, 401);
  assert.equal(verifyAnyDreamNetArtifact({ schema_version: 'x' }, null).ok, true);
  assert.throws(() => createScittScrapiLog(null), /INVALID_ED25519_PUBLIC_KEY_HEX/);
  const hostileEnv = {};
  Object.defineProperty(hostileEnv, 'document', { get() { throw new Error('boom'); } });
  assert.equal(registerDreamNetWebMcp(hostileEnv).registered, false);
  let trapHit = false;
  const p = new Proxy({ a: 1 }, { get() { trapHit = true; return 1; } });
  assert.ok(scanValueForLeaks(p).includes('PROXY_FORBIDDEN'));
  assert.equal(trapHit, false);
});

test('WM-F10 & WM-F11: Armenian & dotless-i homoglyphs caught; Proxy opts rejected without trap', () => {
  assert.ok(scanStringForLeaks('/h\u0585me/alice').includes('LEAK_UNIX_HOME_PATH'));
  assert.ok(scanStringForLeaks('sk-\u0561nt-1234567890').includes('LEAK_SECRET_PREFIX'));
  assert.ok(scanStringForLeaks('.gem\u0131ni/config').includes('LEAK_SANDBOX_DOT_DIR'));
  let artTrap = false, logTrap = false, postTrap = false;
  const kp = generateEd25519Keypair();
  const rArt = verifyAnyDreamNetArtifact({ schema_version: 'x' }, new Proxy({}, { get() { artTrap = true; } }));
  assert.equal(rArt.ok, false);
  assert.equal(artTrap, false);
  assert.throws(() => createScittScrapiLog(new Proxy({ publicKeyHex: kp.publicKeyHex }, { get() { logTrap = true; } })), /PROXY_FORBIDDEN:opts/);
  assert.equal(logTrap, false);
  const log = createScittScrapiLog({ publicKeyHex: kp.publicKeyHex });
  const rPost = log.postEntry({ id: 'x' }, new Proxy({}, { get() { postTrap = true; } }));
  assert.equal(rPost.status, 400);
  assert.equal(postTrap, false);
});
