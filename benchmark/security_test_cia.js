/**
 * HealthGuard IoT — Uji Keamanan Aktif CIA (BAB 4: Uji 1 s.d. Uji 5)
 * Lokasi: benchmark/security_test_cia.js
 *
 * Kasus Uji sesuai Template Laporan Poin 3 (BAB 4.1):
 *   - Uji 1: Normal Transmission (Valid CIA)
 *   - Uji 2: Confidentiality (Eavesdropping / Sniffing Ciphertext)
 *   - Uji 3: Integrity (Ciphertext & Associated Data Tampering 1-bit)
 *   - Uji 4: Authentication (Fake Private Key / Signature Spoofing)
 *   - Uji 5: Replay Attack (Pengiriman Ulang Paket Valid Sebelumnya)
 *
 * Cara pakai:
 *   1. Mode Lokal (instan, tanpa broker MQTT, siap screenshot):
 *        node benchmark/security_test_cia.js
 *   2. Mode Live MQTT (menembak langsung ke Broker MQTT & Server Dashboard aktif
 *      sehingga penolakan tampil live di `docker logs -f health-dashboard`):
 *        node benchmark/security_test_cia.js --live
 */

'use strict';

const fs = require('fs');
const path = require('path');

const DASHBOARD_DIR = path.resolve(__dirname, '../dashboard');
const ascon = require(path.join(DASHBOARD_DIR, 'crypto/ascon'));
const eddsa = require(path.join(DASHBOARD_DIR, 'crypto/eddsa'));
const { createCryptoManager, buildAssociatedData } = require(path.join(DASHBOARD_DIR, 'crypto/secureEnvelope'));

function resolveDashboardModule(modName) {
  try {
    return require(require.resolve(modName, { paths: [DASHBOARD_DIR] }));
  } catch (e) {
    return null;
  }
}

for (const envPath of [path.resolve(__dirname, '../.env'), path.join(DASHBOARD_DIR, '.env')]) {
  if (fs.existsSync(envPath)) {
    if (typeof process.loadEnvFile === 'function') {
      try { process.loadEnvFile(envPath); break; } catch (e) { /* fallback */ }
    }
    const dotenv = resolveDashboardModule('dotenv');
    if (dotenv) { dotenv.config({ path: envPath }); break; }
  }
}

const DEVICE_ID = process.env.DEFAULT_DEVICE_ID || 'device01';
const STATUS_TOPIC = `health/${DEVICE_ID}/status`;
const VITALS_TOPIC = `health/${DEVICE_ID}/vitals`;
const SEP = '================================================================================';

function buildTestPackets(cm) {
  const validPayload = {
    device_id: DEVICE_ID,
    patient_id: 'patient001',
    session_id: `session-sec-${Date.now()}`,
    finger_detected: true,
    heart_rate_bpm: 76,
    spo2_percent: 98,
    hr_valid: true,
    spo2_valid: true,
    timestamp_ms: Date.now()
  };

  // Paket 1: Valid CIA
  const validEnv = cm.wrapSimulatorPacket(VITALS_TOPIC, DEVICE_ID, validPayload);

  // Paket 3: Tampering 1-bit pada ciphertext (ct)
  const tamperedCtEnv = cm.wrapSimulatorPacket(VITALS_TOPIC, DEVICE_ID, validPayload);
  const ctBuf = Buffer.from(tamperedCtEnv.ct, 'base64');
  ctBuf[0] ^= 0x01; // Ubah 1 bit pertama ciphertext
  tamperedCtEnv.ct = ctBuf.toString('base64');

  // Paket 3b: Tampering Associated Data (substitusi topik saat kirim/terima)
  const tamperedAdEnv = cm.wrapSimulatorPacket(VITALS_TOPIC, DEVICE_ID, validPayload);

  // Paket 4: Spoofing (ditandatangani pakai kunci privat palsu penyerang)
  const attackerKeys = eddsa.generateKeyPair();
  const spoofedEnv = cm.wrapEnvelope({
    topic: VITALS_TOPIC,
    deviceId: DEVICE_ID,
    payload: { ...validPayload, heart_rate_bpm: 199 },
    signerPrivateKey: attackerKeys.privateKey,
    seq: validEnv.seq + 10
  });

  // Paket 5: Replay Attack (mengirim ulang persis validEnv)
  const replayEnv = { ...validEnv };

  return { validPayload, validEnv, tamperedCtEnv, tamperedAdEnv, spoofedEnv, replayEnv, attackerKeys };
}

function runLocalSecurityTests() {
  const cm = createCryptoManager({
    dataDir: path.join(DASHBOARD_DIR, 'data'),
    skipPersist: true,
    defaultDeviceId: DEVICE_ID
  });

  const { validPayload, validEnv, tamperedCtEnv, tamperedAdEnv, spoofedEnv, replayEnv, attackerKeys } =
    buildTestPackets(cm);

  const summary = [];

  console.log(SEP);
  console.log(' HealthGuard IoT — Pengujian Ketahanan Keamanan CIA (BAB 4: Uji 1 s.d. Uji 5)');
  console.log(' Protokol: ASCON-AEAD128 (NIST SP 800-232) + Ed25519 (RFC 8032) Encrypt-then-Sign');
  console.log(SEP);

  // UJI 1: Normal Transmission (Valid CIA)
  console.log('\n[UJI 1 — Normal Transmission (Valid CIA)]');
  const res1 = cm.unwrapDeviceEnvelope(VITALS_TOPIC, validEnv, { allowSimulatorKey: true });
  const ok1 = res1.meta.verified &&
              res1.payload.heart_rate_bpm === validPayload.heart_rate_bpm &&
              res1.payload.spo2_percent === validPayload.spo2_percent;
  console.log(`  Payload Asli   : BPM=${validPayload.heart_rate_bpm}, SpO2=${validPayload.spo2_percent}%`);
  console.log(`  Hasil Dekripsi : BPM=${res1.payload.heart_rate_bpm}, SpO2=${res1.payload.spo2_percent}%`);
  console.log(`  Status Verif   : ${ok1 ? 'VALID (Pulih 100% akurat)' : 'GAGAL'}`);
  summary.push({ uji: 'Uji 1 — Normal Transmission (Valid CIA)', status: ok1 ? 'Berhasil' : 'Gagal', bukti: `Verified seq=${res1.meta.seq}, BPM=${res1.payload.heart_rate_bpm}, SpO2=${res1.payload.spo2_percent}%` });

  // UJI 2: Confidentiality (Eavesdropping / Sniffing)
  console.log('\n[UJI 2 — Confidentiality (Eavesdropping / Sniffing)]');
  const wireStr = JSON.stringify(validEnv);
  const leaked = wireStr.includes('76') && wireStr.includes('heart_rate_bpm');
  console.log(`  Paket di Jaringan (MQTT Wire): ${wireStr}`);
  console.log(`  Ciphertext (ct)              : ${validEnv.ct}`);
  console.log(`  Plaintext Terbaca Penyerang? : ${leaked ? 'YA (BOCOR!)' : 'TIDAK (Terenkripsi acak Base64)'}`);
  summary.push({ uji: 'Uji 2 — Confidentiality (Sniffing)', status: !leaked ? 'Berhasil' : 'Gagal', bukti: `ct=${validEnv.ct.slice(0, 36)}...` });

  // UJI 3: Integrity (Ciphertext & AD Tampering)
  console.log('\n[UJI 3 — Integrity (Ciphertext & AD Tampering)]');
  let rej3a = false, msg3a = '';
  try {
    cm.unwrapDeviceEnvelope(VITALS_TOPIC, tamperedCtEnv, { allowSimulatorKey: true });
  } catch (err) {
    rej3a = true;
    msg3a = err.message;
  }
  let rej3b = false, msg3b = '';
  try {
    cm.unwrapDeviceEnvelope(STATUS_TOPIC, tamperedAdEnv, { allowSimulatorKey: true });
  } catch (err) {
    rej3b = true;
    msg3b = err.message;
  }
  // 3c. Uji langsung Tag Ascon-AEAD128 (flip 1 bit pada tag / ciphertext di lapisan AEAD)
  let rej3c = false, msg3c = '';
  try {
    const adBuf = buildAssociatedData(VITALS_TOPIC, DEVICE_ID, tamperedCtEnv.seq);
    ascon.decrypt(
      cm.asconKey,
      Buffer.from(tamperedCtEnv.nonce, 'base64'),
      Buffer.from(tamperedCtEnv.ct, 'base64'),
      Buffer.from(tamperedCtEnv.tag, 'base64'),
      adBuf
    );
  } catch (err) {
    rej3c = true;
    msg3c = err.message;
  }
  console.log(`  3a. Flip 1-bit Ciphertext (Amplop) : ${rej3a ? `DITOLAK -> "${msg3a}"` : 'LOLOS (GAGAL)'}`);
  console.log(`  3b. Manipulasi Topik / AD (Amplop) : ${rej3b ? `DITOLAK -> "${msg3b}"` : 'LOLOS (GAGAL)'}`);
  console.log(`  3c. Verifikasi Tag Ascon-AEAD128   : ${rej3c ? `DITOLAK -> "${msg3c}"` : 'LOLOS (GAGAL)'}`);
  summary.push({ uji: 'Uji 3 — Integrity (Tampering 1-bit)', status: (rej3a && rej3b && rej3c) ? 'Berhasil' : 'Gagal', bukti: `${msg3c}` });

  // UJI 4: Authentication (Key / Signature Spoofing)
  console.log('\n[UJI 4 — Authentication (Key / Signature Spoofing)]');
  let rej4 = false, msg4 = '';
  try {
    cm.unwrapDeviceEnvelope(VITALS_TOPIC, spoofedEnv, { allowSimulatorKey: true });
  } catch (err) {
    rej4 = true;
    msg4 = err.message;
  }
  console.log(`  Kunci Publik Palsu : ${attackerKeys.publicKeyHex}`);
  console.log(`  Respons Sistem     : ${rej4 ? `DITOLAK -> "${msg4}"` : 'LOLOS (GAGAL)'}`);
  summary.push({ uji: 'Uji 4 — Authentication (Spoofing)', status: rej4 ? 'Berhasil' : 'Gagal', bukti: msg4 });

  // UJI 5: Replay Attack
  console.log('\n[UJI 5 — Replay Attack (Pengiriman Ulang Paket Lama)]');
  let rej5 = false, msg5 = '';
  try {
    cm.unwrapDeviceEnvelope(VITALS_TOPIC, replayEnv, { allowSimulatorKey: true });
  } catch (err) {
    rej5 = true;
    msg5 = err.message;
  }
  console.log(`  Kirim Ulang Paket  : seq=${replayEnv.seq}, nonce=${replayEnv.nonce}`);
  console.log(`  Respons Sistem     : ${rej5 ? `DITOLAK -> "${msg5}"` : 'LOLOS (GAGAL)'}`);
  summary.push({ uji: 'Uji 5 — Replay Attack', status: rej5 ? 'Berhasil' : 'Gagal', bukti: msg5 });

  console.log('\n' + SEP);
  console.log(' RINGKASAN TABEL 4.1 (SIAP SALIN KE LAPORAN)');
  console.log(SEP);
  console.log('| Kasus Uji                                | Status   | Bukti Respons Sistem |');
  console.log('|------------------------------------------|----------|----------------------|');
  for (const s of summary) {
    console.log(`| ${s.uji.padEnd(40)} | ${s.status.padEnd(8)} | ${s.bukti} |`);
  }
  console.log(SEP);
}

async function runLiveMqttAttackDemo() {
  const mqtt = resolveDashboardModule('mqtt');
  if (!mqtt) {
    console.error('[!] Paket mqtt tidak ditemukan di dashboard/node_modules.');
    process.exit(1);
  }

  const brokerUrl = process.env.MQTT_BROKER_URL || 'mqtt://localhost:1883';
  const options = {
    clientId: `hg_sec_test_${Math.random().toString(16).slice(2, 8)}`,
    clean: true
  };
  if (process.env.MQTT_USER && process.env.MQTT_USER !== 'CHANGE_ME') {
    options.username = process.env.MQTT_USER;
    options.password = process.env.MQTT_PASS || '';
  }

  const cm = createCryptoManager({
    dataDir: path.join(DASHBOARD_DIR, 'data'),
    skipPersist: true,
    defaultDeviceId: DEVICE_ID
  });

  console.log(`\n[*] MODE LIVE MQTT: Menghubungkan ke ${brokerUrl}...`);
  console.log('    Buka `docker logs -f health-dashboard` di terminal lain untuk merekam penolakan live!\n');

  const client = mqtt.connect(brokerUrl, options);

  client.on('connect', async () => {
    const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
    const { tamperedCtEnv, spoofedEnv } = buildTestPackets(cm);

    // 1. Kirim paket plaintext tanpa enkripsi (harus ditolak CRYPTO_ENFORCE=true)
    console.log('[LIVE ->] Mengirim Uji Plaintext (tanpa enkripsi) ke', STATUS_TOPIC);
    client.publish(STATUS_TOPIC, JSON.stringify({ device_id: DEVICE_ID, status: 'fake_plain', detail: 'Serangan plaintext' }));
    await sleep(1200);

    // 2. Kirim paket Tampering 1-bit ciphertext (Uji 3)
    console.log('[LIVE ->] Mengirim Uji 3 (Tampering 1-bit Ciphertext) ke', VITALS_TOPIC);
    client.publish(VITALS_TOPIC, JSON.stringify(tamperedCtEnv));
    await sleep(1200);

    // 3. Kirim paket Spoofing kunci palsu (Uji 4)
    console.log('[LIVE ->] Mengirim Uji 4 (Spoofing Signature Kunci Palsu) ke', VITALS_TOPIC);
    client.publish(VITALS_TOPIC, JSON.stringify(spoofedEnv));
    await sleep(1200);

    // 4. Kirim paket yang sama 2x untuk Uji 5 (Replay Attack)
    const statusEnv = cm.wrapSimulatorPacket(STATUS_TOPIC, DEVICE_ID, {
      device_id: DEVICE_ID,
      status: 'security_test_probe',
      detail: 'Uji Replay Attack'
    });
    console.log('[LIVE ->] Mengirim Uji 5a (Paket pertama) ke', STATUS_TOPIC);
    client.publish(STATUS_TOPIC, JSON.stringify(statusEnv));
    await sleep(1200);
    console.log('[LIVE ->] Mengirim Uji 5b (REPLAY paket identik yang sama) ke', STATUS_TOPIC);
    client.publish(STATUS_TOPIC, JSON.stringify(statusEnv));
    await sleep(1200);

    console.log('\n[+] Seluruh paket uji serangan live selesai dikirim! Periksa `docker logs -f health-dashboard`.');
    client.end();
  });

  client.on('error', (err) => {
    console.error('[!] Gagal terhubung ke MQTT Broker:', err.message);
    process.exitCode = 1;
  });
}

runLocalSecurityTests();
if (process.argv.includes('--live')) {
  runLiveMqttAttackDemo();
}
