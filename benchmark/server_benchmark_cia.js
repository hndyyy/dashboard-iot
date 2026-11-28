/**
 * HealthGuard IoT — Benchmark Performa Sisi Penerima (Node.js) & MQTT Echo Latency
 * Lokasi: benchmark/server_benchmark_cia.js
 *
 * Cara pakai:
 *   1. Benchmark Penerima (S0–S4 x 31 iterasi, langsung cetak Tabel 3.1, 3.2, & RAM):
 *        node benchmark/server_benchmark_cia.js
 *   2. Mode Echo Latency MQTT (jalankan bersamaan dengan esp32_benchmark_cia.ino):
 *        node benchmark/server_benchmark_cia.js --mqtt-echo
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DASHBOARD_DIR = path.resolve(__dirname, '../dashboard');
const ascon = require(path.join(DASHBOARD_DIR, 'crypto/ascon'));
const eddsa = require(path.join(DASHBOARD_DIR, 'crypto/eddsa'));
const { createCryptoManager } = require(path.join(DASHBOARD_DIR, 'crypto/secureEnvelope'));

function resolveDashboardModule(modName) {
  try {
    return require(require.resolve(modName, { paths: [DASHBOARD_DIR] }));
  } catch (e) {
    return null;
  }
}

// Muat .env root atau dashboard
for (const envPath of [path.resolve(__dirname, '../.env'), path.join(DASHBOARD_DIR, '.env')]) {
  if (fs.existsSync(envPath)) {
    if (typeof process.loadEnvFile === 'function') {
      try { process.loadEnvFile(envPath); break; } catch (e) { /* fallback */ }
    }
    const dotenv = resolveDashboardModule('dotenv');
    if (dotenv) { dotenv.config({ path: envPath }); break; }
  }
}

const ITERATIONS = 31;
const DEVICE_ID = process.env.DEFAULT_DEVICE_ID || 'device01';
const VITALS_TOPIC = `health/${DEVICE_ID}/vitals`;

const SAMPLE_PLAINTEXT_OBJ = {
  device_id: DEVICE_ID,
  patient_id: 'patient001',
  session_id: 'session-bench-001',
  finger_detected: true,
  heart_rate_bpm: 78,
  spo2_percent: 98,
  hr_valid: true,
  spo2_valid: true,
  timestamp_ms: 45120
};
const SAMPLE_PLAINTEXT = JSON.stringify(SAMPLE_PLAINTEXT_OBJ);

function nsToUs(ns) {
  return Number(ns) / 1000;
}

function summarize(arr) {
  const sum = arr.reduce((a, b) => a + b, 0);
  return {
    avg: sum / arr.length,
    min: Math.min(...arr),
    max: Math.max(...arr)
  };
}

function runServerBenchmark() {
  const cm = createCryptoManager({
    dataDir: path.join(DASHBOARD_DIR, 'data'),
    skipPersist: true,
    defaultDeviceId: DEVICE_ID
  });

  const ptBuf = Buffer.from(SAMPLE_PLAINTEXT, 'utf8');
  const ptLen = ptBuf.length;

  // Warmup singkat JIT V8 agar iterasi pertama tidak bias terlalu tinggi
  for (let w = 0; w < 5; w++) {
    const n = crypto.randomBytes(16);
    const enc = ascon.encrypt(cm.asconKey, n, ptBuf, Buffer.alloc(0));
    ascon.decrypt(cm.asconKey, n, enc.ciphertext, enc.tag, Buffer.alloc(0));
    ascon.hash256(ptBuf);
    const sig = eddsa.sign(ptBuf, cm.simulatorKeys.privateKey);
    eddsa.verify(ptBuf, sig, cm.simulatorKeys.publicKey);
  }

  const modes = [
    { code: 'S0', name: 'Baseline (Plaintext)' },
    { code: 'S1', name: 'Confidentiality (Ascon-AEAD128)' },
    { code: 'S2', name: 'Integrity (Ascon-Hash256)' },
    { code: 'S3', name: 'Authentication (Ed25519)' },
    { code: 'S4', name: 'Gabungan CIA (Ascon+Ed25519)' }
  ];

  const rows = [];

  for (let m = 0; m < modes.length; m++) {
    const txTimes = [];
    const rxTimes = [];
    let lastPacketBytes = ptLen;

    const heapBefore = process.memoryUsage().heapUsed;
    let peakHeap = heapBefore;

    for (let i = 1; i <= ITERATIONS; i++) {
      const nonce = crypto.randomBytes(16);

      if (m === 0) {
        // S0: Plaintext
        const t0 = process.hrtime.bigint();
        const packet = JSON.stringify(SAMPLE_PLAINTEXT_OBJ);
        const t1 = process.hrtime.bigint();
        lastPacketBytes = Buffer.byteLength(packet, 'utf8');

        const r0 = process.hrtime.bigint();
        const parsed = JSON.parse(packet);
        const r1 = process.hrtime.bigint();
        if (!parsed.device_id) throw new Error('S0 parse fail');

        txTimes.push(nsToUs(t1 - t0));
        rxTimes.push(nsToUs(r1 - r0));
      } else if (m === 1) {
        // S1: Confidentiality saja (Ascon-AEAD128)
        const t0 = process.hrtime.bigint();
        const { ciphertext, tag } = ascon.encrypt(cm.asconKey, nonce, ptBuf, Buffer.alloc(0));
        const packet = JSON.stringify({
          alg: ascon.ALGORITHM,
          nonce: nonce.toString('base64'),
          ct: ciphertext.toString('base64')
        });
        const t1 = process.hrtime.bigint();
        lastPacketBytes = Buffer.byteLength(packet, 'utf8');

        const r0 = process.hrtime.bigint();
        const env = JSON.parse(packet);
        const plain = ascon.decrypt(
          cm.asconKey,
          Buffer.from(env.nonce, 'base64'),
          Buffer.from(env.ct, 'base64'),
          tag,
          Buffer.alloc(0)
        );
        const r1 = process.hrtime.bigint();
        if (plain.length !== ptLen) throw new Error('S1 decrypt fail');

        txTimes.push(nsToUs(t1 - t0));
        rxTimes.push(nsToUs(r1 - r0));
      } else if (m === 2) {
        // S2: Integrity saja (Ascon-Hash256)
        const t0 = process.hrtime.bigint();
        const digest = ascon.hash256(ptBuf);
        const packet = JSON.stringify({
          alg: 'ASCON-Hash256',
          data: SAMPLE_PLAINTEXT_OBJ,
          hash: digest.toString('base64')
        });
        const t1 = process.hrtime.bigint();
        lastPacketBytes = Buffer.byteLength(packet, 'utf8');

        const r0 = process.hrtime.bigint();
        const env = JSON.parse(packet);
        const expected = ascon.hash256(Buffer.from(JSON.stringify(env.data), 'utf8'));
        const ok = crypto.timingSafeEqual(expected, Buffer.from(env.hash, 'base64'));
        const r1 = process.hrtime.bigint();
        if (!ok) throw new Error('S2 hash fail');

        txTimes.push(nsToUs(t1 - t0));
        rxTimes.push(nsToUs(r1 - r0));
      } else if (m === 3) {
        // S3: Authentication saja (Ed25519)
        const t0 = process.hrtime.bigint();
        const sig = eddsa.sign(ptBuf, cm.simulatorKeys.privateKey);
        const packet = JSON.stringify({
          sig_alg: eddsa.ALGORITHM,
          data: SAMPLE_PLAINTEXT_OBJ,
          sig: sig.toString('base64')
        });
        const t1 = process.hrtime.bigint();
        lastPacketBytes = Buffer.byteLength(packet, 'utf8');

        const r0 = process.hrtime.bigint();
        const env = JSON.parse(packet);
        const ok = eddsa.verify(
          Buffer.from(JSON.stringify(env.data), 'utf8'),
          Buffer.from(env.sig, 'base64'),
          cm.simulatorKeys.publicKey
        );
        const r1 = process.hrtime.bigint();
        if (!ok) throw new Error('S3 verify fail');

        txTimes.push(nsToUs(t1 - t0));
        rxTimes.push(nsToUs(r1 - r0));
      } else {
        // S4: Gabungan CIA penuh (Ascon-AEAD128 + Ed25519 Encrypt-then-Sign)
        const t0 = process.hrtime.bigint();
        const env = cm.wrapSimulatorPacket(VITALS_TOPIC, DEVICE_ID, SAMPLE_PLAINTEXT_OBJ);
        const packet = JSON.stringify(env);
        const t1 = process.hrtime.bigint();
        lastPacketBytes = Buffer.byteLength(packet, 'utf8');

        const r0 = process.hrtime.bigint();
        const parsedEnv = JSON.parse(packet);
        const res = cm.unwrapDeviceEnvelope(VITALS_TOPIC, parsedEnv, { allowSimulatorKey: true });
        const r1 = process.hrtime.bigint();
        if (!res.meta.verified) throw new Error('S4 unwrap fail');

        txTimes.push(nsToUs(t1 - t0));
        rxTimes.push(nsToUs(r1 - r0));
      }

      const curHeap = process.memoryUsage().heapUsed;
      if (curHeap > peakHeap) peakHeap = curHeap;
    }

    const txStat = summarize(txTimes);
    const rxStat = summarize(rxTimes);
    const overheadBytes = lastPacketBytes - ptLen;
    const overheadPct = (overheadBytes / ptLen) * 100;

    rows.push({
      ...modes[m],
      txStat,
      rxStat,
      plainBytes: ptLen,
      packetBytes: lastPacketBytes,
      overheadBytes,
      overheadPct,
      heapDeltaBytes: Math.max(0, peakHeap - heapBefore),
      heapTotalBytes: peakHeap
    });
  }

  const sep = '================================================================================================';
  console.log(sep);
  console.log(` HASIL BENCHMARK PENERIMA / SERVER NODE.JS (${process.version} | ${ITERATIONS} Iterasi/Skenario)`);
  console.log(sep);

  console.log('\n[TABEL 3.1 — SISI PENERIMA (SERVER NODE.JS)] Waktu Komputasi (us)');
  console.log('| Mode | Deskripsi                       | Iterasi | Avg Penerima (us) | Min - Maks Penerima (us)  | Avg Wrap Server (us) |');
  console.log('|------|---------------------------------|---------|-------------------|---------------------------|----------------------|');
  for (const r of rows) {
    console.log(
      `| ${r.code}   | ${r.name.padEnd(31)} | ${String(ITERATIONS).padStart(7)} | ${r.rxStat.avg.toFixed(2).padStart(17)} | ` +
      `${r.rxStat.min.toFixed(2).padStart(10)} - ${r.rxStat.max.toFixed(2).padEnd(12)} | ${r.txStat.avg.toFixed(2).padStart(20)} |`
    );
  }

  console.log('\n[TABEL 3.2 — OVERHEAD UKURAN PAKET]');
  console.log('| Mode | Plaintext (B) | Paket Akhir (B) | Overhead (Byte) | Overhead (%) |');
  console.log('|------|---------------|-----------------|-----------------|--------------|');
  for (const r of rows) {
    console.log(
      `| ${r.code}   | ${String(r.plainBytes).padStart(13)} | ${String(r.packetBytes).padStart(15)} | ` +
      `${('+' + r.overheadBytes + ' B').padStart(15)} | ${(r.overheadPct.toFixed(2) + '%').padStart(12)} |`
    );
  }

  console.log('\n[INFO RAM HEAP NODE.JS]');
  for (const r of rows) {
    console.log(`  ${r.code} (${r.name}): Peak Heap = ${(r.heapTotalBytes / 1024).toFixed(1)} KB (Delta +${r.heapDeltaBytes} Byte)`);
  }
  console.log(sep);
}

function runMqttEchoListener() {
  const mqtt = resolveDashboardModule('mqtt');
  if (!mqtt) {
    console.error('[!] Paket mqtt tidak ditemukan di dashboard/node_modules. Jalankan `cd dashboard && npm install`.');
    process.exit(1);
  }

  const brokerUrl = process.env.MQTT_BROKER_URL || 'mqtt://localhost:1883';
  const options = {
    clientId: `hg_bench_echo_${Math.random().toString(16).slice(2, 8)}`,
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

  console.log(`[*] Mode MQTT Echo Latency aktif -> Menghubungkan ke ${brokerUrl}...`);
  const client = mqtt.connect(brokerUrl, options);

  const stats = {};

  client.on('connect', () => {
    console.log('[+] Terhubung ke MQTT Broker! Menunggu paket dari esp32_benchmark_cia.ino pada topik health/+/bench ...');
    client.subscribe('health/+/bench');
  });

  client.on('message', (topic, msgBuf) => {
    const raw = msgBuf.toString('utf8');
    const firstBar = raw.indexOf('|');
    const secondBar = raw.indexOf('|', firstBar + 1);
    if (firstBar < 0 || secondBar < 0) return;

    const mode = raw.slice(0, firstBar);
    const seq = raw.slice(firstBar + 1, secondBar);
    const body = raw.slice(secondBar + 1);
    const devId = topic.split('/')[1] || DEVICE_ID;

    const t0 = process.hrtime.bigint();
    let status = 'OK';
    try {
      if (mode === 'S4') {
        const env = JSON.parse(body);
        cm.unwrapDeviceEnvelope(`health/${devId}/vitals`, env, { allowSimulatorKey: true });
      } else if (mode === 'S2') {
        const env = JSON.parse(body);
        const h = ascon.hash256(Buffer.from(JSON.stringify(env.data), 'utf8'));
        if (!crypto.timingSafeEqual(h, Buffer.from(env.hash, 'base64'))) status = 'HASH_FAIL';
      } else {
        JSON.parse(body);
      }
    } catch (e) {
      status = `ERR:${e.message}`;
    }
    const t1 = process.hrtime.bigint();
    const rxUs = nsToUs(t1 - t0);

    // Balas ACK secepat mungkin agar ESP32 dapat menghitung RTT/2
    client.publish(`health/${devId}/bench_ack`, seq);

    if (!stats[mode]) stats[mode] = [];
    stats[mode].push(rxUs);

    if (stats[mode].length === ITERATIONS) {
      const s = summarize(stats[mode]);
      console.log(`[DONE ${mode}] ${ITERATIONS} paket diterima (${status}) | Waktu Penerima Server: Avg=${s.avg.toFixed(2)} us (Min=${s.min.toFixed(2)} us, Max=${s.max.toFixed(2)} us)`);
    }
  });

  client.on('error', (err) => {
    console.error('[!] MQTT Error:', err.message);
  });
}

if (process.argv.includes('--mqtt-echo')) {
  runMqttEchoListener();
} else {
  runServerBenchmark();
}
