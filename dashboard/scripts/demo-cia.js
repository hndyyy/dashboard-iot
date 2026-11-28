/**
 * HealthGuard IoT - Script Demo & Audit CIA (Confidentiality, Integrity, Authentication)
 *
 * Cara pakai:
 *   1. Demo lokal end-to-end (Tahap 1 s.d. 4 siap screenshot):
 *        npm run demo:cia
 *   2. Audit server aktif (login + /api/crypto/status + /api/sessions/:id/verify):
 *        npm run demo:cia -- --live
 *      Opsional env: DEMO_URL=http://localhost:3000 ADMIN_USER=admin ADMIN_PASSWORD=admin123
 */

'use strict';

const path = require('path');
const fs = require('fs');
const ascon = require('../crypto/ascon');
const { createCryptoManager, buildAssociatedData } = require('../crypto/secureEnvelope');

// Muat .env bila tersedia agar kredensial & kunci selaras dengan server
const envCandidates = [
  path.resolve(__dirname, '../../.env'),
  path.resolve(__dirname, '../.env')
];
for (const envPath of envCandidates) {
  if (fs.existsSync(envPath)) {
    if (typeof process.loadEnvFile === 'function') {
      try {
        process.loadEnvFile(envPath);
        break;
      } catch (e) {
        // fallback ke dotenv
      }
    }
    try {
      require('dotenv').config({ path: envPath });
      break;
    } catch (e) {
      // abaikan jika dotenv tidak tersedia
    }
  }
}

const SEP = '========================================================================';

function runOfflineDemo() {
  const cm = createCryptoManager({
    dataDir: path.resolve(__dirname, '../data'),
    skipPersist: true
  });

  const deviceId = process.env.DEFAULT_DEVICE_ID || 'device01';
  const topic = `health/${deviceId}/vitals`;

  console.log(SEP);
  console.log(' HealthGuard IoT — Demo & Verifikasi Pipeline Keamanan CIA');
  console.log(' Algoritma: Ascon-AEAD128 (NIST SP 800-232) + Ed25519 (RFC 8032)');
  console.log(SEP);

  // ------------------------------------------------------------------
  // 1. Pembacaan Sensor (Plaintext)
  // ------------------------------------------------------------------
  const sensorPlaintext = {
    device_id: deviceId,
    patient_id: 'patient001',
    session_id: `session-demo-${Date.now()}`,
    finger_detected: true,
    heart_rate_bpm: 78,
    spo2_percent: 98,
    hr_valid: true,
    spo2_valid: true,
    timestamp_ms: Date.now()
  };
  const plaintextStr = JSON.stringify(sensorPlaintext);

  console.log('\n[1. PEMBACAAN SENSOR (PLAINTEXT)]');
  console.log(`  Sensor MAX30102 : Heart Rate = ${sensorPlaintext.heart_rate_bpm} BPM, SpO2 = ${sensorPlaintext.spo2_percent}%`);
  console.log(`  Payload JSON    : ${plaintextStr}`);

  // ------------------------------------------------------------------
  // 2. Proses Confidentiality (C) — Enkripsi & Dekripsi Ascon-AEAD128
  // ------------------------------------------------------------------
  const envelope = cm.wrapSimulatorPacket(topic, deviceId, sensorPlaintext);
  const adStr = buildAssociatedData(topic, deviceId, envelope.seq).toString('utf8');
  const unwrapped = cm.unwrapDeviceEnvelope(topic, envelope, { allowSimulatorKey: true });

  console.log('\n[2. PROSES CONFIDENTIALITY (C) — ASCON-AEAD128]');
  console.log(`  Algoritma       : ${envelope.alg} (128-bit Key, 128-bit Nonce)`);
  console.log(`  Nonce (Base64)  : ${envelope.nonce}`);
  console.log(`  Ciphertext (ct) : ${envelope.ct}`);
  console.log(`  Hasil Dekripsi  : ${JSON.stringify(unwrapped.payload)}`);
  console.log(`  Kecocokan Plain : ${JSON.stringify(unwrapped.payload) === plaintextStr ? 'COCOK (100% identik)' : 'TIDAK COCOK'}`);

  // ------------------------------------------------------------------
  // 3. Proses Integrity (I) — Tag Ascon-AEAD128 + Ascon-Hash256 + Uji Tamper
  // ------------------------------------------------------------------
  const tagHex = Buffer.from(envelope.tag, 'base64').toString('hex');
  const hashHex = ascon.hash256(plaintextStr).toString('hex');

  // Uji modifikasi 1-bit pada tag (integritas gagal)
  const nonceBuf = Buffer.from(envelope.nonce, 'base64');
  const ctBuf = Buffer.from(envelope.ct, 'base64');
  const tamperedTag = Buffer.from(envelope.tag, 'base64');
  tamperedTag[0] ^= 0x01;
  let tamperRejected = false;
  let tamperError = '';
  try {
    ascon.decrypt(cm.asconKey, nonceBuf, ctBuf, tamperedTag, adStr);
  } catch (err) {
    tamperRejected = true;
    tamperError = err.message;
  }

  console.log('\n[3. PROSES INTEGRITY (I) — TAG AUTENTIKASI & HASH]');
  console.log(`  Associated Data : ${adStr}`);
  console.log(`  Ascon Tag (b64) : ${envelope.tag}`);
  console.log(`  Ascon Tag (hex) : ${tagHex}`);
  console.log(`  Ascon-Hash256   : ${hashHex}`);
  console.log(`  Status Tag Asli : VALID`);
  console.log(`  Uji Tamper 1-bit: ${tamperRejected ? `DITOLAK (${tamperError})` : 'GAGAL MENDETEKSI'}`);

  // ------------------------------------------------------------------
  // 4. Proses Authentication (A) — Signature Ed25519 & Token Auth
  // ------------------------------------------------------------------
  const authToken = cm.createSignedAuthToken({
    userId: 1,
    username: process.env.ADMIN_USER || 'admin',
    fullName: process.env.ADMIN_FULLNAME || 'Administrator HealthGuard',
    role: 'admin',
    expiresAt: Date.now() + 24 * 60 * 60 * 1000
  });
  const verifiedToken = cm.verifySignedAuthToken(authToken);

  // Uji replay paket yang sama (harus ditolak)
  let replayRejected = false;
  let replayReason = '';
  try {
    cm.unwrapDeviceEnvelope(topic, envelope, { allowSimulatorKey: true });
  } catch (err) {
    replayRejected = true;
    replayReason = err.message;
  }

  console.log('\n[4. PROSES AUTHENTICATION (A) — ED25519 SIGNATURE & AUTH TOKEN]');
  console.log(`  Algoritma Sig   : ${envelope.sig_alg} (RFC 8032, 64-byte signature)`);
  console.log(`  Device PubKey   : ${cm.simulatorKeys.publicKeyHex}`);
  console.log(`  Server PubKey   : ${cm.serverKeys.publicKeyHex}`);
  console.log(`  Packet Sig (b64): ${envelope.sig}`);
  console.log(`  Status Paket    : ${unwrapped.meta.verified ? 'VALID' : 'INVALID'} (seq=${unwrapped.meta.seq})`);
  console.log(`  Uji Replay      : ${replayRejected ? `DITOLAK (${replayReason})` : 'GAGAL MENDETEKSI'}`);
  console.log(`  Auth Token      : ${authToken}`);
  console.log(`  Status Token    : ${verifiedToken ? `VALID (user=${verifiedToken.username}, role=${verifiedToken.role})` : 'INVALID'}`);
  console.log(`\n${SEP}`);
}

async function runLiveAudit() {
  const baseUrl = (process.env.DEMO_URL || `http://localhost:${process.env.PORT || 3000}`).replace(/\/+$/, '');
  const username = process.env.ADMIN_USER || 'admin';
  const password = process.env.ADMIN_PASSWORD || 'admin123';

  console.log('\n' + SEP);
  console.log(` AUDIT LIVE SERVER ENDPOINTS (${baseUrl})`);
  console.log(SEP);

  // 1. Login -> dapatkan Ed25519 Auth Token
  const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password })
  });
  const loginData = await loginRes.json();
  if (!loginRes.ok || !loginData.success || !loginData.token) {
    throw new Error(`Login gagal (${loginRes.status}): ${loginData.error || 'unknown error'}`);
  }
  const token = loginData.token;
  const authHeaders = { Authorization: `Bearer ${token}` };

  console.log('\n[LIVE 1] POST /api/auth/login -> Token Auth Ed25519');
  console.log(`  User   : ${loginData.user.username} (${loginData.user.role})`);
  console.log(`  Token  : ${token}`);
  console.log('  Status : VALID');

  // 2. Verifikasi Token via /api/auth/me
  const meRes = await fetch(`${baseUrl}/api/auth/me`, { headers: authHeaders });
  const meData = await meRes.json();
  console.log('\n[LIVE 2] GET /api/auth/me -> Verifikasi Bearer Token');
  console.log(`  Status : ${meRes.ok && meData.success ? 'VALID' : 'INVALID'} (${JSON.stringify(meData.user)})`);

  // 3. Status & Statistik Kriptografi
  const cryptoRes = await fetch(`${baseUrl}/api/crypto/status`, { headers: authHeaders });
  const cryptoData = await cryptoRes.json();
  console.log('\n[LIVE 3] GET /api/crypto/status -> Status Kriptografi Server');
  console.log(JSON.stringify(cryptoData.crypto, null, 2));

  // 4. Verifikasi Tanda Tangan Ed25519 pada Sesi Terakhir yang Selesai
  const histRes = await fetch(`${baseUrl}/api/sessions/history?limit=10`, { headers: authHeaders });
  const histData = await histRes.json();
  const signedSession = (histData.sessions || []).find(s => s.signature_ed25519);

  console.log('\n[LIVE 4] GET /api/sessions/:sessionId/verify -> Audit Tanda Tangan Sesi DB');
  if (!signedSession) {
    console.log('  (Belum ada sesi selesai bertanda tangan di database. Jalankan 1 sesi di dashboard terlebih dahulu.)');
  } else {
    const verifyRes = await fetch(`${baseUrl}/api/sessions/${encodeURIComponent(signedSession.session_id)}/verify`, {
      headers: authHeaders
    });
    const verifyData = await verifyRes.json();
    console.log(JSON.stringify(verifyData, null, 2));
  }
  console.log(SEP);
}

async function main() {
  const isLive = process.argv.includes('--live');
  runOfflineDemo();
  if (isLive) {
    try {
      await runLiveAudit();
    } catch (err) {
      console.error(`\n[!] Audit live gagal: ${err.message}`);
      console.error('    Pastikan server dashboard sedang berjalan (npm start / docker compose up).');
      process.exitCode = 1;
    }
  }
}

main();
