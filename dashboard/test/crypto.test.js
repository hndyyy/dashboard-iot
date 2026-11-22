/**
 * HealthGuard IoT - Automated Cryptographic Test Suite
 * Menguji:
 *   1. Ascon-AEAD128 & Ascon-Hash256 (NIST SP 800-232)
 *   2. EdDSA / Ed25519 (RFC 8032 Section 7.1 Official Test Vectors)
 *   3. Hybrid Encrypt-then-Sign SecureEnvelope + Anti-Replay + Session Signing + Auth Token
 *   4. Interoperabilitas C++ Firmware ESP32 (ascon_aead128.h, ed25519_ref.h, crypto_envelope.h) <-> Node.js Backend
 */

'use strict';

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const ascon = require('../crypto/ascon');
const eddsa = require('../crypto/eddsa');
const { createCryptoManager } = require('../crypto/secureEnvelope');

let passed = 0;
function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    console.error(`  [FAIL] ${name}`);
    console.error('        ', err.message);
    process.exitCode = 1;
  }
}

console.log('\n=== 1. Ascon-AEAD128 & Ascon-Hash256 (NIST SP 800-232) ===');

test('Ascon-AEAD128 round-trip lintas panjang payload & AD (0..128 byte)', () => {
  const key = Buffer.from('000102030405060708090a0b0c0d0e0f', 'hex');
  const nonce = Buffer.from('101112131415161718191a1b1c1d1e1f', 'hex');
  const lengths = [0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 127];

  for (const ptLen of lengths) {
    for (const adLen of [0, 1, 8, 15, 16, 25]) {
      const pt = crypto.randomBytes(ptLen);
      const ad = crypto.randomBytes(adLen);
      const { ciphertext, tag } = ascon.encrypt(key, nonce, pt, ad);
      assert.strictEqual(ciphertext.length, pt.length);
      assert.strictEqual(tag.length, 16);

      const decrypted = ascon.decrypt(key, nonce, ciphertext, tag, ad);
      assert.ok(decrypted.equals(pt), `Mismatch pada ptLen=${ptLen}, adLen=${adLen}`);
    }
  }
});

test('Ascon-AEAD128 menolak manipulasi 1-bit pada ciphertext, tag, AD, key, atau nonce', () => {
  const key = crypto.randomBytes(16);
  const nonce = crypto.randomBytes(16);
  const ad = Buffer.from('HG-v1|health/device01/vitals|device01|1');
  const pt = Buffer.from(JSON.stringify({ heart_rate_bpm: 78, spo2_percent: 98 }));
  const { ciphertext, tag } = ascon.encrypt(key, nonce, pt, ad);

  // Flip 1 bit in ciphertext
  const badCt = Buffer.from(ciphertext);
  badCt[0] ^= 0x01;
  assert.throws(() => ascon.decrypt(key, nonce, badCt, tag, ad));

  // Flip 1 bit in tag
  const badTag = Buffer.from(tag);
  badTag[15] ^= 0x80;
  assert.throws(() => ascon.decrypt(key, nonce, ciphertext, badTag, ad));

  // Modify AD
  const badAd = Buffer.from('HG-v1|health/device02/vitals|device01|1');
  assert.throws(() => ascon.decrypt(key, nonce, ciphertext, tag, badAd));

  // Wrong key
  const badKey = Buffer.from(key);
  badKey[0] ^= 0x01;
  assert.throws(() => ascon.decrypt(badKey, nonce, ciphertext, tag, ad));

  // Wrong nonce
  const badNonce = Buffer.from(nonce);
  badNonce[0] ^= 0x01;
  assert.throws(() => ascon.decrypt(key, badNonce, ciphertext, tag, ad));
});

test('Ascon-Hash256 menghasilkan digest 32-byte deterministik & sensitif perubahan 1-bit', () => {
  const h1 = ascon.hash256('healthguard-iot');
  const h2 = ascon.hash256('healthguard-iot');
  const h3 = ascon.hash256('healthguard-ioT');
  assert.strictEqual(h1.length, 32);
  assert.ok(h1.equals(h2));
  assert.ok(!h1.equals(h3));
});

console.log('\n=== 2. EdDSA / Ed25519 (RFC 8032 Section 7.1 Test Vectors) ===');

const RFC8032_VECTORS = [
  {
    name: 'RFC 8032 TEST 1 (empty message)',
    seed: '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60',
    pub:  'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
    msg:  '',
    sig:  'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155' +
          '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'
  },
  {
    name: 'RFC 8032 TEST 2 (1-byte 0x72)',
    seed: '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
    pub:  '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c',
    msg:  '72',
    sig:  '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da' +
          '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'
  },
  {
    name: 'RFC 8032 TEST 3 (2-byte 0xaf82)',
    seed: 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
    pub:  'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025',
    msg:  'af82',
    sig:  '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac' +
          '18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'
  }
];

for (const tv of RFC8032_VECTORS) {
  test(`Node.js Ed25519 cocok bit-for-bit dengan ${tv.name}`, () => {
    const kp = eddsa.keyPairFromSeedHex(tv.seed);
    assert.strictEqual(kp.publicKeyHex, tv.pub);
    const msgBuf = Buffer.from(tv.msg, 'hex');
    const sigBuf = eddsa.sign(msgBuf, kp.privateKey);
    assert.strictEqual(sigBuf.toString('hex'), tv.sig);
    assert.strictEqual(eddsa.verify(msgBuf, sigBuf, kp.publicKey), true);

    // Tampered signature must fail
    const badSig = Buffer.from(sigBuf);
    badSig[0] ^= 0x01;
    assert.strictEqual(eddsa.verify(msgBuf, badSig, kp.publicKey), false);
  });
}

console.log('\n=== 3. Hybrid SecureEnvelope (Ascon-AEAD128 + Ed25519 Encrypt-then-Sign) ===');

test('Wrap & Unwrap MQTT envelope (Device -> Server) + Anti-Replay + Tamper Rejection', () => {
  const cm = createCryptoManager({
    skipPersist: true,
    defaultDeviceId: 'device01',
    asconSharedKeyHex: '000102030405060708090a0b0c0d0e0f',
    serverEd25519SeedHex: RFC8032_VECTORS[0].seed,
    simulatorEd25519SeedHex: RFC8032_VECTORS[1].seed,
    deviceEd25519PublicKeyHex: RFC8032_VECTORS[1].pub
  });

  const topic = 'health/device01/vitals';
  const vitals = {
    device_id: 'device01',
    patient_id: 'patient001',
    session_id: 'session-12345',
    finger_detected: true,
    heart_rate_bpm: 76,
    spo2_percent: 98,
    hr_valid: true,
    spo2_valid: true
  };

  const env1 = cm.wrapSimulatorPacket(topic, 'device01', vitals);
  assert.strictEqual(env1.alg, 'ASCON-AEAD128');
  assert.strictEqual(env1.sig_alg, 'Ed25519');

  // Valid unwrap
  const res1 = cm.unwrapDeviceEnvelope(topic, env1);
  assert.deepStrictEqual(res1.payload, vitals);
  assert.strictEqual(res1.meta.verified, true);

  // Replay exact same envelope must fail (duplicate nonce / seq)
  assert.throws(() => cm.unwrapDeviceEnvelope(topic, env1), /Replay|duplikat|out-of-order/i);

  // Topic substitution attack must fail
  const env2 = cm.wrapSimulatorPacket(topic, 'device01', vitals);
  assert.throws(() => cm.unwrapDeviceEnvelope('health/device01/status', env2), /Ed25519/);

  // Tampering ciphertext must fail at Ed25519 signature check BEFORE decryption
  const env3 = cm.wrapSimulatorPacket(topic, 'device01', vitals);
  const ctBuf = Buffer.from(env3.ct, 'base64');
  ctBuf[0] ^= 0xff;
  env3.ct = ctBuf.toString('base64');
  assert.throws(() => cm.unwrapDeviceEnvelope(topic, env3), /Ed25519/);

  // Authenticated boot status with seq=1 resets replay state safely
  const bootTopic = 'health/device01/status';
  const bootEnv = cm.wrapEnvelope({
    topic: bootTopic,
    deviceId: 'device01',
    payload: { device_id: 'device01', status: 'online', detail: 'rebooted' },
    signerPrivateKey: cm.simulatorKeys.privateKey,
    seq: 1
  });
  const bootRes = cm.unwrapDeviceEnvelope(bootTopic, bootEnv);
  assert.strictEqual(bootRes.payload.status, 'online');
});

test('Session Summary Ed25519 Signature & Tamper Detection', () => {
  const cm = createCryptoManager({
    skipPersist: true,
    asconSharedKeyHex: '000102030405060708090a0b0c0d0e0f',
    serverEd25519SeedHex: RFC8032_VECTORS[0].seed,
    simulatorEd25519SeedHex: RFC8032_VECTORS[1].seed
  });

  const summary = {
    session_id: 'session-999',
    patient_id: 'patient001',
    device_id: 'device01',
    duration_seconds: 30,
    started_at: '2026-11-20T08:00:00.000Z',
    ended_at: '2026-11-20T08:00:30.000Z',
    avg_heart_rate: 75,
    avg_spo2: 98,
    min_heart_rate: 72,
    max_heart_rate: 79,
    total_samples: 25,
    diagnosis: 'Normal (Tanda Vital Stabil & Optimal)',
    status: 'completed'
  };

  const sig = cm.signSessionSummary(summary);
  assert.strictEqual(cm.verifySessionSummary(summary, sig), true);

  // Tamper avg_heart_rate in DB record -> verification MUST fail
  const tampered = { ...summary, avg_heart_rate: 120 };
  assert.strictEqual(cm.verifySessionSummary(tampered, sig), false);
});

test('Ed25519-Signed Operator Auth Token (Create, Verify, Tamper, Expiration)', () => {
  const cm = createCryptoManager({
    skipPersist: true,
    asconSharedKeyHex: '000102030405060708090a0b0c0d0e0f',
    serverEd25519SeedHex: RFC8032_VECTORS[0].seed,
    simulatorEd25519SeedHex: RFC8032_VECTORS[1].seed
  });

  const token = cm.createSignedAuthToken({
    userId: 1,
    username: 'admin',
    fullName: 'Administrator',
    role: 'admin',
    expiresAt: Date.now() + 60000
  });
  const decoded = cm.verifySignedAuthToken(token);
  assert.strictEqual(decoded.username, 'admin');
  assert.strictEqual(decoded.role, 'admin');

  // Tamper token payload
  const [bodyPart, sigPart] = token.split('.');
  const fakeBody = Buffer.from(JSON.stringify({ userId: 1, username: 'hacker', role: 'admin', expiresAt: Date.now() + 60000 }))
    .toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  assert.strictEqual(cm.verifySignedAuthToken(`${fakeBody}.${sigPart}`), null);

  // Expired token
  const expiredToken = cm.createSignedAuthToken({
    userId: 1,
    username: 'admin',
    role: 'admin',
    expiresAt: Date.now() - 1000
  });
  assert.strictEqual(cm.verifySignedAuthToken(expiredToken), null);
});

console.log('\n=== 4. Interoperabilitas C++ ESP32 Firmware <-> Node.js Backend ===');

test('Compile & jalankan header C++ ESP32 (Ascon-AEAD128 + Ed25519) melawan Node.js', () => {
  const firmwareDir = path.resolve(__dirname, '../../perangkat/firmware');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hg-interop-'));
  const cppFile = path.join(tmpDir, 'interop_test.cpp');
  const binFile = path.join(tmpDir, 'interop_test');

  const cm = createCryptoManager({
    skipPersist: true,
    defaultDeviceId: 'device01',
    asconSharedKeyHex: '000102030405060708090a0b0c0d0e0f',
    serverEd25519SeedHex: RFC8032_VECTORS[0].seed,
    simulatorEd25519SeedHex: RFC8032_VECTORS[1].seed,
    deviceEd25519PublicKeyHex: RFC8032_VECTORS[1].pub
  });

  // Server -> ESP32 command envelope generated by Node.js
  const cmdTopic = 'health/device01/session';
  const cmdPayload = { status: 'authorized', session_id: 'session-cpp-01', patient_id: 'patient001', duration_seconds: 30 };
  const serverEnv = cm.wrapServerCommand(cmdTopic, 'device01', cmdPayload);

  const cppSource = `
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include "crypto_envelope.h"

static void hex_to_bytes(const char* hex, uint8_t* out, size_t len) {
  for (size_t i = 0; i < len; i++) {
    unsigned int v = 0;
    sscanf(hex + 2 * i, "%02x", &v);
    out[i] = (uint8_t)v;
  }
}

static void print_hex(const uint8_t* buf, size_t len) {
  for (size_t i = 0; i < len; i++) printf("%02x", buf[i]);
}

int main() {
  // 1. Verify RFC 8032 Test Vector 1 in C++
  uint8_t tv1_seed[32], tv1_pk[32], tv1_sk[64], tv1_sig[64];
  hex_to_bytes("${RFC8032_VECTORS[0].seed}", tv1_seed, 32);
  ed25519_keypair_from_seed(tv1_pk, tv1_sk, tv1_seed);
  ed25519_sign(tv1_sig, NULL, 0, tv1_sk);

  uint8_t exp_pk[32], exp_sig[64];
  hex_to_bytes("${RFC8032_VECTORS[0].pub}", exp_pk, 32);
  hex_to_bytes("${RFC8032_VECTORS[0].sig}", exp_sig, 64);
  if (memcmp(tv1_pk, exp_pk, 32) != 0) { fprintf(stderr, "C++ RFC8032 TV1 pk mismatch\\n"); return 10; }
  if (memcmp(tv1_sig, exp_sig, 64) != 0) { fprintf(stderr, "C++ RFC8032 TV1 sig mismatch\\n"); return 11; }
  if (ed25519_verify(tv1_sig, NULL, 0, tv1_pk) != 0) { fprintf(stderr, "C++ RFC8032 TV1 verify failed\\n"); return 12; }

  // 2. Verify RFC 8032 Test Vector 3 (2-byte 0xaf82)
  uint8_t tv3_seed[32], tv3_pk[32], tv3_sk[64], tv3_sig[64], tv3_exp_sig[64];
  uint8_t tv3_msg[2] = { 0xaf, 0x82 };
  hex_to_bytes("${RFC8032_VECTORS[2].seed}", tv3_seed, 32);
  hex_to_bytes("${RFC8032_VECTORS[2].sig}", tv3_exp_sig, 64);
  ed25519_keypair_from_seed(tv3_pk, tv3_sk, tv3_seed);
  ed25519_sign(tv3_sig, tv3_msg, 2, tv3_sk);
  if (memcmp(tv3_sig, tv3_exp_sig, 64) != 0) { fprintf(stderr, "C++ RFC8032 TV3 sig mismatch\\n"); return 13; }
  if (ed25519_verify(tv3_sig, tv3_msg, 2, tv3_pk) != 0) { fprintf(stderr, "C++ RFC8032 TV3 verify failed\\n"); return 14; }

  // 3. Unwrap Node.js Server -> ESP32 envelope in C++
  uint8_t ascon_key[16], server_pk[32];
  hex_to_bytes("000102030405060708090a0b0c0d0e0f", ascon_key, 16);
  hex_to_bytes("${RFC8032_VECTORS[0].pub}", server_pk, 32);

  char decrypted[512];
  int pt_len = hg_unwrap_envelope_fields(
    "${cmdTopic}",
    "device01",
    ${serverEnv.seq},
    "${serverEnv.nonce}",
    "${serverEnv.ct}",
    "${serverEnv.tag}",
    "${serverEnv.sig}",
    ascon_key,
    server_pk,
    decrypted,
    sizeof(decrypted)
  );
  if (pt_len < 0) { fprintf(stderr, "C++ unwrap Node.js envelope failed: %d\\n", pt_len); return 20; }

  // Verify tampered signature returns -2
  char bad_sig[128];
  strncpy(bad_sig, "${serverEnv.sig}", sizeof(bad_sig) - 1);
  bad_sig[sizeof(bad_sig) - 1] = '\\0';
  bad_sig[0] = (bad_sig[0] == 'A') ? 'B' : 'A';
  int bad_res = hg_unwrap_envelope_fields(
    "${cmdTopic}", "device01", ${serverEnv.seq},
    "${serverEnv.nonce}", "${serverEnv.ct}", "${serverEnv.tag}", bad_sig,
    ascon_key, server_pk, decrypted, sizeof(decrypted)
  );
  if (bad_res != -2) { fprintf(stderr, "Expected -2 for tampered sig, got %d\\n", bad_res); return 21; }

  // 4. Wrap ESP32 -> Server vitals envelope in C++ and print to stdout for Node.js to unwrap
  uint8_t dev_seed[32], dev_pk[32], dev_sk[64];
  hex_to_bytes("${RFC8032_VECTORS[1].seed}", dev_seed, 32);
  ed25519_keypair_from_seed(dev_pk, dev_sk, dev_seed);

  uint8_t nonce[16] = { 0xa1,0xb2,0xc3,0xd4,0xe5,0xf6,0x07,0x18,0x29,0x3a,0x4b,0x5c,0x6d,0x7e,0x8f,0x90 };
  const char* vitals_json = "{\\"device_id\\":\\"device01\\",\\"patient_id\\":\\"patient001\\",\\"session_id\\":\\"session-cpp-01\\",\\"finger_detected\\":true,\\"heart_rate_bpm\\":79,\\"spo2_percent\\":98,\\"hr_valid\\":true,\\"spo2_valid\\":true}";
  char out_env[1536];
  int env_len = hg_wrap_envelope(
    "health/device01/vitals",
    "device01",
    7,
    ascon_key,
    nonce,
    dev_sk,
    vitals_json,
    out_env,
    sizeof(out_env)
  );
  if (env_len <= 0) { fprintf(stderr, "C++ wrap envelope failed\\n"); return 30; }

  // Output decrypted server command and wrapped ESP32 envelope separated by newline
  printf("%s\\n%s\\n", decrypted, out_env);
  return 0;
}
`;

  try {
    fs.writeFileSync(cppFile, cppSource, 'utf8');
    execFileSync('g++', ['-O2', '-Wall', '-Wextra', '-I', firmwareDir, cppFile, '-o', binFile], {
      stdio: 'pipe'
    });
    const stdout = execFileSync(binFile, [], { encoding: 'utf8' }).trim();
    const [decryptedCmdLine, cppEnvelopeLine] = stdout.split('\n');

    // Verify C++ decrypted Node.js command identically
    assert.deepStrictEqual(JSON.parse(decryptedCmdLine), cmdPayload);

    // Verify Node.js unwraps & verifies C++ ESP32 envelope identically
    const cppEnvObj = JSON.parse(cppEnvelopeLine);
    const unwrapped = cm.unwrapDeviceEnvelope('health/device01/vitals', cppEnvObj);
    assert.strictEqual(unwrapped.meta.verified, true);
    assert.strictEqual(unwrapped.meta.seq, 7);
    assert.strictEqual(unwrapped.payload.heart_rate_bpm, 79);
    assert.strictEqual(unwrapped.payload.spo2_percent, 98);
    assert.strictEqual(unwrapped.payload.session_id, 'session-cpp-01');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

console.log(`\nSelesai: ${passed} pengujian berhasil.`);
if (process.exitCode && process.exitCode !== 0) {
  process.exit(process.exitCode);
}
