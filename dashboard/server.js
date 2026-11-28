/**
 * HealthGuard IoT - Backend Server
 * Menangani koneksi MQTT (Mosquitto), WebSocket Real-time, Validasi Sesi ESP32,
 * Database Pengukuran SQLite, dan Simulator ESP32 bawaan.
 */

const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

// Muat konfigurasi dari file .env jika ada (root atau direktori lokal)
const envCandidates = [
  path.resolve(__dirname, '../.env'),
  path.resolve(__dirname, '.env')
];
for (const envPath of envCandidates) {
  if (fs.existsSync(envPath)) {
    if (typeof process.loadEnvFile === 'function') {
      try {
        process.loadEnvFile(envPath);
        break;
      } catch (e) {
        // Fallback jika parser bawaan gagal
      }
    }
    try {
      require('dotenv').config({ path: envPath });
      break;
    } catch (e) {
      // dotenv opsional jika dijalankan minimalis
    }
  }
}

const { WebSocketServer } = require('ws');
const mqtt = require('mqtt');
const { createCryptoManager, buildAssociatedData } = require('./crypto/secureEnvelope');
const ascon = require('./crypto/ascon');
let mysql = null;
try {
  mysql = require('mysql2/promise');
} catch (e) {
  // mysql2 opsional jika dijalankan minimalis
}

const app = express();
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

const PORT = process.env.PORT || 3000;
const MQTT_BROKER = process.env.MQTT_BROKER_URL || 'mqtt://localhost:1883';
const MQTT_USER = process.env.MQTT_USER || '';
const MQTT_PASS = process.env.MQTT_PASS || '';
const DEFAULT_DEVICE_ID = process.env.DEFAULT_DEVICE_ID || 'device01';
const CRYPTO_DEBUG_LOG = String(process.env.CRYPTO_DEBUG_LOG ?? 'true').toLowerCase() !== 'false';

function logCryptoPacket(direction, { topic, envelope, plaintextObj, verified, error }) {
  if (!CRYPTO_DEBUG_LOG) return;
  const line = '----------------------------------------------------------------';
  const dirLabel = direction === 'TX' ? 'TX (Server -> Device)' : 'RX (Device -> Server)';
  const seq = envelope && envelope.seq !== undefined ? envelope.seq : '-';
  const devId = (envelope && envelope.device_id) || (plaintextObj && plaintextObj.device_id) || '-';

  console.log(line);
  console.log(`[CRYPTO ${dirLabel}] Topic: ${topic} | Device: ${devId} | Seq: ${seq}`);

  if (error) {
    console.log(`  [STATUS] INVALID / DITOLAK : ${error}`);
    console.log(line);
    return;
  }

  const adStr = buildAssociatedData(topic, devId, seq).toString('utf8');
  const tagHex = envelope && envelope.tag ? Buffer.from(envelope.tag, 'base64').toString('hex') : '-';
  const plaintextStr = typeof plaintextObj === 'string' ? plaintextObj : JSON.stringify(plaintextObj);
  const payloadHashHex = ascon.hash256(plaintextStr).toString('hex');

  if (direction === 'TX') {
    console.log(`  [1] Plaintext         : ${plaintextStr}`);
    console.log(`  [C] Confidentiality   : Alg=${envelope.alg} | Nonce(b64)=${envelope.nonce}`);
    console.log(`      Ciphertext (ct)   : ${envelope.ct}`);
    console.log(`  [I] Integrity (Tag)   : AD="${adStr}"`);
    console.log(`      Ascon Tag (b64)   : ${envelope.tag}`);
    console.log(`      Ascon Tag (hex)   : ${tagHex}`);
    console.log(`      Ascon-Hash256     : ${payloadHashHex}`);
    console.log(`  [A] Authentication    : Alg=${envelope.sig_alg} | Status=SIGNED`);
    console.log(`      Signature (sig)   : ${envelope.sig}`);
  } else {
    const statusText = verified ? 'VALID' : 'INVALID';
    console.log(`  [A] Authentication    : Alg=${envelope.sig_alg} | Nonce(b64)=${envelope.nonce} | Status=${statusText}`);
    console.log(`      Signature (sig)   : ${envelope.sig}`);
    console.log(`  [I] Integrity (Tag)   : AD="${adStr}" | Status=${statusText}`);
    console.log(`      Ascon Tag (b64)   : ${envelope.tag}`);
    console.log(`      Ascon Tag (hex)   : ${tagHex}`);
    console.log(`      Ascon-Hash256     : ${payloadHashHex}`);
    console.log(`  [C] Confidentiality   : Alg=${envelope.alg} | Decrypt=${statusText}`);
    console.log(`      Ciphertext (ct)   : ${envelope.ct}`);
    console.log(`      Plaintext (Hasil) : ${plaintextStr}`);
  }
  console.log(line);
}

// Konfigurasi Database MySQL / MariaDB
const DB_HOST = process.env.DB_HOST || '';
const DB_PORT = parseInt(process.env.DB_PORT, 10) || 3306;
const DB_USER = process.env.DB_USER || 'healthuser';
const DB_PASSWORD = process.env.DB_PASSWORD || '';
const DB_NAME = process.env.DB_NAME || 'healthguard';

// Kredensial Default Administrator
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const ADMIN_FULLNAME = process.env.ADMIN_FULLNAME || 'Administrator HealthGuard';

// Helper Hashing Password (scrypt aman bawaan Node.js crypto)
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string' || !storedHash.includes(':')) {
    return false;
  }
  const [salt, key] = storedHash.split(':');
  try {
    const keyBuffer = Buffer.from(key, 'hex');
    const derivedKey = crypto.scryptSync(password, salt, 64);
    return crypto.timingSafeEqual(keyBuffer, derivedKey);
  } catch (err) {
    return false;
  }
}

// Inisialisasi Modul Kriptografi Hibrida (Ascon-AEAD128 NIST SP 800-232 + EdDSA Ed25519 RFC 8032)
const cryptoManager = createCryptoManager({
  dataDir: path.join(__dirname, 'data'),
  defaultDeviceId: DEFAULT_DEVICE_ID
});

// Daftar token yang dicabut saat logout (Ed25519 Signed Tokens)
const revokedTokens = new Set();

function createAuthToken(user) {
  const expiresAt = Date.now() + 24 * 60 * 60 * 1000; // Berlaku 24 jam
  return cryptoManager.createSignedAuthToken({
    userId: user.id,
    username: user.username,
    fullName: user.full_name,
    role: user.role,
    expiresAt
  });
}

function verifyToken(token) {
  if (!token || revokedTokens.has(token)) return null;
  return cryptoManager.verifySignedAuthToken(token);
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  const token = (authHeader && authHeader.startsWith('Bearer '))
    ? authHeader.slice(7)
    : (req.query.token || req.headers['x-auth-token']);

  const session = verifyToken(token);
  if (!session) {
    return res.status(401).json({ success: false, error: 'Sesi login tidak valid atau telah berakhir. Silakan login kembali.' });
  }
  req.user = session;
  next();
}

function adminOnlyMiddleware(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).json({ success: false, error: 'Akses ditolak: Hanya administrator yang diizinkan mengakses fitur ini.' });
  }
  next();
}

let dbPool = null;
let isDbConnected = false;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Database Penyimpanan JSON / SQLite Fallback
const DATA_DIR = path.join(__dirname, 'data');
if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const DB_FILE = path.join(DATA_DIR, 'health_records.json');
let db = {
  users: [],
  patients: [
    { patient_id: 'patient001', display_name: 'Pasien Demo 001', birth_year: 1998, created_at: new Date().toISOString() },
    { patient_id: 'patient002', display_name: 'Pasien Demo 002', birth_year: 2001, created_at: new Date().toISOString() }
  ],
  sessions: [],
  measurements: []
};

// Muat database jika sudah ada
if (fs.existsSync(DB_FILE)) {
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf8');
    db = JSON.parse(raw);
    if (!db.users) db.users = [];
    console.log('[+] Database lokal berhasil dimuat dari disk.');
  } catch (e) {
    console.warn('[!] Gagal membaca database, menggunakan inisialisasi awal:', e.message);
  }
}

function saveDb() {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2), 'utf8');
  } catch (e) {
    console.error('[!] Gagal menyimpan database:', e.message);
  }
}

// Inisialisasi Database MySQL / MariaDB jika DB_HOST dikonfigurasi
async function ensureTables() {
  if (!dbPool) return;
  try {
    await dbPool.query(`
      CREATE TABLE IF NOT EXISTS patients (
        patient_id VARCHAR(64) PRIMARY KEY,
        nik VARCHAR(32) NULL,
        display_name VARCHAR(128) NOT NULL,
        birth_place VARCHAR(64) NULL,
        birth_date VARCHAR(32) NULL,
        birth_year INT NULL,
        gender VARCHAR(24) NULL,
        blood_type VARCHAR(16) NULL,
        address TEXT NULL,
        village_district VARCHAR(128) NULL,
        city_province VARCHAR(128) NULL,
        religion VARCHAR(32) NULL,
        marital_status VARCHAR(32) NULL,
        occupation VARCHAR(64) NULL,
        phone VARCHAR(32) NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    `);

    const patientCols = [
      ['nik', 'VARCHAR(32) NULL'],
      ['birth_place', 'VARCHAR(64) NULL'],
      ['birth_date', 'VARCHAR(32) NULL'],
      ['gender', 'VARCHAR(24) NULL'],
      ['blood_type', 'VARCHAR(16) NULL'],
      ['address', 'TEXT NULL'],
      ['village_district', 'VARCHAR(128) NULL'],
      ['city_province', 'VARCHAR(128) NULL'],
      ['religion', 'VARCHAR(32) NULL'],
      ['marital_status', 'VARCHAR(32) NULL'],
      ['occupation', 'VARCHAR(64) NULL'],
      ['phone', 'VARCHAR(32) NULL']
    ];
    for (const [col, def] of patientCols) {
      try {
        await dbPool.query(`ALTER TABLE patients ADD COLUMN IF NOT EXISTS ${col} ${def};`);
      } catch (e) {
        // Abaikan jika kolom sudah ada
      }
    }

    await dbPool.query(`
      CREATE TABLE IF NOT EXISTS sessions (
        session_id VARCHAR(64) PRIMARY KEY,
        patient_id VARCHAR(64) NOT NULL,
        device_id VARCHAR(64) NOT NULL,
        duration_seconds INT NOT NULL DEFAULT 30,
        avg_heart_rate INT NULL,
        avg_spo2 INT NULL,
        min_heart_rate INT NULL,
        max_heart_rate INT NULL,
        total_samples INT NOT NULL DEFAULT 0,
        diagnosis VARCHAR(128) NULL,
        crypto_algorithm VARCHAR(64) NULL,
        signature_ed25519 VARCHAR(128) NULL,
        status ENUM('authorized','completed','cancelled','expired') NOT NULL,
        started_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        ended_at TIMESTAMP NULL,
        FOREIGN KEY (patient_id) REFERENCES patients(patient_id) ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    `);

    // Migrasi kolom ringkasan & kriptografi jika tabel sessions sudah ada sebelumnya
    const sessionCols = [
      ['duration_seconds', 'INT NOT NULL DEFAULT 30'],
      ['avg_heart_rate', 'INT NULL'],
      ['avg_spo2', 'INT NULL'],
      ['min_heart_rate', 'INT NULL'],
      ['max_heart_rate', 'INT NULL'],
      ['total_samples', 'INT NOT NULL DEFAULT 0'],
      ['diagnosis', 'VARCHAR(128) NULL'],
      ['crypto_algorithm', 'VARCHAR(64) NULL'],
      ['signature_ed25519', 'VARCHAR(128) NULL']
    ];
    for (const [col, def] of sessionCols) {
      try {
        await dbPool.query(`ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ${col} ${def};`);
      } catch (e) {
        // Abaikan jika sudah ada atau sintaks ALTER berbeda di versi DB tertentu
      }
    }

    await dbPool.query(`
      CREATE TABLE IF NOT EXISTS measurements (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        session_id VARCHAR(64) NOT NULL,
        patient_id VARCHAR(64) NOT NULL,
        device_id VARCHAR(64) NOT NULL,
        heart_rate_bpm INT NULL,
        spo2_percent INT NULL,
        finger_detected TINYINT(1) NOT NULL DEFAULT 0,
        hr_valid TINYINT(1) NOT NULL DEFAULT 0,
        spo2_valid TINYINT(1) NOT NULL DEFAULT 0,
        crypto_verified TINYINT(1) NOT NULL DEFAULT 0,
        packet_seq BIGINT NULL,
        measured_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    `);

    const measurementCols = [
      ['crypto_verified', 'TINYINT(1) NOT NULL DEFAULT 0'],
      ['packet_seq', 'BIGINT NULL']
    ];
    for (const [col, def] of measurementCols) {
      try {
        await dbPool.query(`ALTER TABLE measurements ADD COLUMN IF NOT EXISTS ${col} ${def};`);
      } catch (e) {
        // Abaikan jika sudah ada
      }
    }

    await dbPool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(64) UNIQUE NOT NULL,
        password_hash VARCHAR(255) NOT NULL,
        full_name VARCHAR(128) NOT NULL,
        role ENUM('admin', 'operator') NOT NULL DEFAULT 'operator',
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    `);

    await dbPool.query(`
      INSERT INTO patients (patient_id, display_name, birth_year)
      VALUES 
        ('patient001', 'Pasien Demo 001', 1998),
        ('patient002', 'Pasien Demo 002', 2001)
      ON DUPLICATE KEY UPDATE display_name = VALUES(display_name);
    `);
    console.log('[+] Skema tabel MySQL/MariaDB siap.');
  } catch (err) {
    console.error('[!] Gagal memastikan struktur tabel database:', err.message);
  }
}

// Memastikan Akun Administrator Default Tersedia
async function ensureAdminUser() {
  const hash = hashPassword(ADMIN_PASSWORD);
  if (dbPool && isDbConnected) {
    try {
      const [rows] = await dbPool.query('SELECT id FROM users WHERE username = ?', [ADMIN_USER]);
      if (rows.length === 0) {
        await dbPool.query(
          'INSERT INTO users (username, password_hash, full_name, role) VALUES (?, ?, ?, ?)',
          [ADMIN_USER, hash, ADMIN_FULLNAME, 'admin']
        );
        console.log(`[+] Akun admin default '${ADMIN_USER}' berhasil disiapkan di MySQL.`);
      }
    } catch (err) {
      console.error('[!] Gagal memastikan akun admin di MySQL:', err.message);
    }
  }

  // Juga sinkronkan ke database lokal / fallback
  if (!db.users) db.users = [];
  const existing = db.users.find(u => u.username === ADMIN_USER);
  if (!existing) {
    db.users.push({
      id: 1,
      username: ADMIN_USER,
      password_hash: hash,
      full_name: ADMIN_FULLNAME,
      role: 'admin',
      created_at: new Date().toISOString()
    });
    saveDb();
    console.log(`[+] Akun admin default '${ADMIN_USER}' disiapkan di database lokal.`);
  }
}

// Helper Operasi Pengguna (MySQL dengan JSON Fallback)
async function findUserByUsername(username) {
  if (dbPool && isDbConnected) {
    try {
      const [rows] = await dbPool.query('SELECT * FROM users WHERE username = ?', [username]);
      if (rows && rows.length > 0) return rows[0];
    } catch (err) {
      console.warn('[!] Gagal mencari user di MySQL, fallback ke lokal:', err.message);
    }
  }
  return (db.users || []).find(u => u.username.toLowerCase() === username.toLowerCase()) || null;
}

async function getAllUsers() {
  if (dbPool && isDbConnected) {
    try {
      const [rows] = await dbPool.query('SELECT id, username, full_name, role, created_at FROM users ORDER BY id ASC');
      return rows;
    } catch (err) {
      console.warn('[!] Gagal membaca daftar user dari MySQL, fallback ke lokal:', err.message);
    }
  }
  return (db.users || []).map(({ password_hash, ...u }) => u);
}

async function createUser({ username, password, fullName, role }) {
  const hash = hashPassword(password);
  if (dbPool && isDbConnected) {
    try {
      const [result] = await dbPool.query(
        'INSERT INTO users (username, password_hash, full_name, role) VALUES (?, ?, ?, ?)',
        [username, hash, fullName, role]
      );
      return { id: result.insertId, username, full_name: fullName, role, created_at: new Date().toISOString() };
    } catch (err) {
      console.error('[!] Gagal membuat user di MySQL:', err.message);
      throw err;
    }
  }
  const nextId = (db.users || []).length > 0 ? Math.max(...db.users.map(u => u.id || 0)) + 1 : 1;
  const newUser = {
    id: nextId,
    username,
    password_hash: hash,
    full_name: fullName,
    role,
    created_at: new Date().toISOString()
  };
  db.users = db.users || [];
  db.users.push(newUser);
  saveDb();
  const { password_hash, ...safeUser } = newUser;
  return safeUser;
}

async function deleteUser(id) {
  if (dbPool && isDbConnected) {
    try {
      const [result] = await dbPool.query('DELETE FROM users WHERE id = ?', [id]);
      return result.affectedRows > 0;
    } catch (err) {
      console.error('[!] Gagal menghapus user di MySQL:', err.message);
      throw err;
    }
  }
  db.users = db.users || [];
  const idx = db.users.findIndex(u => u.id === Number(id));
  if (idx !== -1) {
    db.users.splice(idx, 1);
    saveDb();
    return true;
  }
  return false;
}

async function syncPatientsFromDb() {
  if (!dbPool || !isDbConnected) return;
  try {
    const [rows] = await dbPool.query(
      `SELECT patient_id, nik, display_name, birth_place, birth_date, birth_year,
              gender, blood_type, address, village_district, city_province,
              religion, marital_status, occupation, phone, created_at
       FROM patients ORDER BY patient_id ASC`
    );
    if (rows && rows.length > 0) {
      db.patients = rows.map(r => ({
        patient_id: r.patient_id,
        nik: r.nik || null,
        display_name: r.display_name,
        birth_place: r.birth_place || null,
        birth_date: r.birth_date || null,
        birth_year: r.birth_year || null,
        gender: r.gender || null,
        blood_type: r.blood_type || null,
        address: r.address || null,
        village_district: r.village_district || null,
        city_province: r.city_province || null,
        religion: r.religion || null,
        marital_status: r.marital_status || null,
        occupation: r.occupation || null,
        phone: r.phone || null,
        created_at: r.created_at ? new Date(r.created_at).toISOString() : new Date().toISOString()
      }));
      saveDb();
      console.log(`[+] Sinkronisasi ${rows.length} pasien dari MySQL berhasil.`);
    }
  } catch (err) {
    console.warn('[!] Gagal menyinkronkan data pasien dari MySQL:', err.message);
  }
}

async function initDatabase() {
  if (!DB_HOST) {
    console.log('[i] DB_HOST tidak diisi. Menggunakan penyimpanan file JSON lokal.');
    await ensureAdminUser();
    return;
  }
  if (!mysql) {
    console.warn('[!] Paket mysql2 tidak tersedia. Menggunakan penyimpanan lokal.');
    await ensureAdminUser();
    return;
  }

  console.log(`[*] Menghubungkan ke Database MySQL/MariaDB di ${DB_HOST}:${DB_PORT}/${DB_NAME}...`);

  const maxRetries = 20;
  for (let attempt = 1; attempt <= maxRetries; attempt++) {
    try {
      dbPool = mysql.createPool({
        host: DB_HOST,
        port: DB_PORT,
        user: DB_USER,
        password: DB_PASSWORD,
        database: DB_NAME,
        waitForConnections: true,
        connectionLimit: 10,
        queueLimit: 0
      });

      await dbPool.query('SELECT 1');
      isDbConnected = true;
      console.log('[+] Berhasil terhubung ke database MySQL/MariaDB!');
      await ensureTables();
      await ensureAdminUser();
      await syncPatientsFromDb();
      break;
    } catch (err) {
      console.warn(`[!] Percobaan koneksi database ke-${attempt}/${maxRetries} gagal: ${err.message}. Mencoba lagi dalam 3 detik...`);
      if (attempt === maxRetries) {
        console.error('[!] Gagal terhubung ke database setelah beberapa percobaan. Menggunakan penyimpanan lokal fallback.');
        await ensureAdminUser();
      } else {
        await new Promise(r => setTimeout(r, 3000));
      }
    }
  }
}

// State Aktif Runtime
let activeSession = null; // { session_id, patient_id, device_id, duration_seconds, started_at, status: 'authorized', samples: [] }
let activeSessionTimer = null;
let simulatorInterval = null;
let isSimulatorRunning = false;
let simulatorDeviceId = DEFAULT_DEVICE_ID;
let lastDeviceStatus = null;
let mqttClient = null;
let isMqttConnected = false;

function getPublicActiveSession() {
  if (!activeSession) return null;
  return {
    session_id: activeSession.session_id,
    patient_id: activeSession.patient_id,
    device_id: activeSession.device_id,
    duration_seconds: activeSession.duration_seconds,
    started_at: activeSession.started_at,
    status: activeSession.status
  };
}

// Broadcast ke semua klien WebSocket browser
function broadcast(type, data) {
  const payload = JSON.stringify({ type, data });
  wss.clients.forEach(client => {
    if (client.readyState === 1) { // OPEN
      client.send(payload);
    }
  });
}

// Inisialisasi Koneksi MQTT
function initMqtt() {
  console.log(`[*] Menghubungkan ke MQTT Broker: ${MQTT_BROKER}...`);

  const options = {
    clientId: `health_dashboard_${Math.random().toString(16).substring(2, 8)}`,
    clean: true,
    connectTimeout: 4000,
    reconnectPeriod: 5000
  };

  if (MQTT_USER && MQTT_USER !== 'CHANGE_ME') {
    options.username = MQTT_USER;
    options.password = MQTT_PASS;
  }

  mqttClient = mqtt.connect(MQTT_BROKER, options);

  mqttClient.on('connect', () => {
    isMqttConnected = true;
    console.log('[+] Terhubung ke MQTT Broker Mosquitto!');
    broadcast('mqtt_status', { connected: true, message: `Terhubung (${MQTT_BROKER})` });

    // Subscribe ke telemetri dan status ESP32 sesuai health_monitor.ino
    mqttClient.subscribe('health/+/vitals', (err) => {
      if (!err) console.log('[+] Subscribed ke: health/+/vitals');
    });

    mqttClient.subscribe('health/+/status', (err) => {
      if (!err) console.log('[+] Subscribed ke: health/+/status');
    });
  });

  mqttClient.on('error', (err) => {
    console.warn('[!] MQTT Connection Warning/Error:', err.message);
    isMqttConnected = false;
    broadcast('mqtt_status', { connected: false, message: `Gagal: ${err.message}` });
  });

  mqttClient.on('offline', () => {
    isMqttConnected = false;
    broadcast('mqtt_status', { connected: false, message: 'Offline (Mencoba ulang...)' });
  });

  mqttClient.on('message', (topic, message) => {
    processIncomingMqttPayload(topic, message.toString(), { allowSimulatorKey: false });
  });
}

// Proses & Verifikasi Kriptografi Paket MQTT Masuk (Ascon-AEAD128 + Ed25519)
function processIncomingMqttPayload(topic, payloadStr, opts = {}) {
  try {
    const raw = typeof payloadStr === 'string' ? JSON.parse(payloadStr) : payloadStr;
    let data = raw;
    let cryptoMeta = { verified: false, algorithm: 'plaintext', seq: null };

    if (cryptoManager.isSecureEnvelope(raw)) {
      const unwrapped = cryptoManager.unwrapDeviceEnvelope(topic, raw, opts);
      data = unwrapped.payload;
      cryptoMeta = unwrapped.meta;
      logCryptoPacket('RX', {
        topic,
        envelope: raw,
        plaintextObj: data,
        verified: cryptoMeta.verified
      });
    } else if (cryptoManager.enforceCrypto) {
      const errMsg = `Paket plaintext pada topik '${topic}' DITOLAK (CRYPTO_ENFORCE=true)`;
      console.warn(`[!] KEAMANAN: ${errMsg}.`);
      logCryptoPacket('RX', { topic, envelope: raw, error: errMsg });
      return false;
    } else {
      console.warn(`[!] PERINGATAN: Paket plaintext diterima pada '${topic}' karena CRYPTO_ENFORCE=false.`);
    }

    if (topic.endsWith('/vitals')) {
      handleIncomingVitals(data, cryptoMeta);
    } else if (topic.endsWith('/status')) {
      handleIncomingStatus(data, cryptoMeta);
    }
    return true;
  } catch (e) {
    console.error(`[!] Paket MQTT pada '${topic}' ditolak:`, e.message);
    logCryptoPacket('RX', { topic, error: e.message });
    return false;
  }
}

// Validasi & Simpan Telemetri Vitals (Wajib sesuai aturan validasi + verifikasi Ascon & Ed25519)
function handleIncomingVitals(data, cryptoMeta = { verified: false, algorithm: 'plaintext', seq: null }) {
  // 1. Validasi struktur
  if (!data || !data.session_id || !data.device_id) {
    console.warn('[!] Paket vitals ditolak: session_id atau device_id kosong');
    return;
  }

  // 2. Validasi status sesi aktif di backend (tidak boleh menerima jika tidak authorized)
  if (!activeSession || activeSession.session_id !== data.session_id) {
    console.warn(`[!] Paket vitals ditolak: Sesi '${data.session_id}' tidak aktif atau tidak terotorisasi`);
    return;
  }

  // 3. Gunakan patient_id dari database sesi terdaftar (bukan mempercayai mentah payload)
  const patientId = activeSession.patient_id;

  const hrValid = Boolean(data.hr_valid && data.heart_rate_bpm > 0 && data.heart_rate_bpm < 250);
  const spo2Valid = Boolean(data.spo2_valid && data.spo2_percent >= 0 && data.spo2_percent <= 100);

  const measurement = {
    id: db.measurements.length + 1,
    session_id: data.session_id,
    patient_id: patientId,
    device_id: data.device_id,
    heart_rate_bpm: hrValid ? data.heart_rate_bpm : null,
    spo2_percent: spo2Valid ? data.spo2_percent : null,
    finger_detected: Boolean(data.finger_detected),
    hr_valid: hrValid,
    spo2_valid: spo2Valid,
    crypto_verified: Boolean(cryptoMeta && cryptoMeta.verified),
    crypto_algorithm: (cryptoMeta && cryptoMeta.algorithm) || 'plaintext',
    packet_seq: (cryptoMeta && cryptoMeta.seq) || null,
    measured_at: new Date().toISOString()
  };

  // Simpan hanya jika jari terdeteksi atau ada data valid
  if (data.finger_detected) {
    db.measurements.push(measurement);
    saveDb();

    // Catat ke kumpulan sampel sesi aktif untuk perhitungan rata-rata
    if (activeSession && activeSession.session_id === data.session_id) {
      if (!activeSession.samples) activeSession.samples = [];
      if (hrValid || spo2Valid) {
        activeSession.samples.push({
          heart_rate_bpm: hrValid ? data.heart_rate_bpm : null,
          spo2_percent: spo2Valid ? data.spo2_percent : null,
          time: new Date()
        });
      }
    }

    if (dbPool && isDbConnected) {
      dbPool.query(
        `INSERT INTO measurements (session_id, patient_id, device_id, heart_rate_bpm, spo2_percent, finger_detected, hr_valid, spo2_valid, crypto_verified, packet_seq, measured_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          measurement.session_id,
          measurement.patient_id,
          measurement.device_id,
          measurement.heart_rate_bpm,
          measurement.spo2_percent,
          measurement.finger_detected ? 1 : 0,
          measurement.hr_valid ? 1 : 0,
          measurement.spo2_valid ? 1 : 0,
          measurement.crypto_verified ? 1 : 0,
          measurement.packet_seq,
          new Date(measurement.measured_at)
        ]
      ).catch(err => {
        console.error('[!] Gagal menyimpan measurement ke MySQL:', err.message);
      });
    }
  }

  // Siarkan ke dashboard frontend via WebSocket
  broadcast('vitals', measurement);
}

// Penanganan Status Perangkat ESP32
function handleIncomingStatus(data, cryptoMeta = { verified: false, algorithm: 'plaintext', seq: null }) {
  const verifiedTag = cryptoMeta && cryptoMeta.verified ? `[${cryptoMeta.algorithm} OK]` : '[PLAINTEXT]';
  console.log(`[i] Status ESP32 [${data.device_id}] ${verifiedTag}: ${data.status} - ${data.detail}`);
  const statusPayload = {
    ...data,
    crypto_verified: Boolean(cryptoMeta && cryptoMeta.verified),
    crypto_algorithm: (cryptoMeta && cryptoMeta.algorithm) || 'plaintext'
  };
  lastDeviceStatus = statusPayload;
  broadcast('status', statusPayload);

  // Jika ESP32 melaporkan durasi pengukuran telah selesai (completed), tuntaskan sesi & rata-rata
  if (data && data.status === 'completed' && activeSession && activeSession.device_id === data.device_id) {
    finalizeSession(activeSession.session_id, 'completed');
  }
}

// Kirim Otorisasi Sesi ke ESP32 via MQTT (Terenkripsi Ascon-AEAD128 + Ditandatangani Ed25519)
function publishSessionCommand(deviceId, status, sessionId, patientId, durationSeconds = 30) {
  const topic = `health/${deviceId}/session`;
  const commandObj = (status === 'authorized')
    ? {
        status: 'authorized',
        session_id: sessionId,
        patient_id: patientId,
        duration_seconds: durationSeconds
      }
    : { status: 'stop' };

  const secureEnvelope = cryptoManager.wrapServerCommand(topic, deviceId, commandObj);
  const payload = JSON.stringify(secureEnvelope);
  logCryptoPacket('TX', {
    topic,
    envelope: secureEnvelope,
    plaintextObj: commandObj,
    verified: true
  });

  if (mqttClient && isMqttConnected) {
    mqttClient.publish(topic, payload, { qos: 1 }, (err) => {
      if (err) console.error('[!] Gagal mempublikasikan sesi terenkripsi ke MQTT:', err);
      else console.log(`[+] Perintah sesi '${status}' terenkripsi Ascon-AEAD128 + Ed25519 (seq=${secureEnvelope.seq}, durasi=${durationSeconds}s) terkirim ke: ${topic}`);
    });
  } else {
    console.log(`[i] [Simulator/Lokal] Perintah sesi '${status}' dibungkus Ascon-AEAD128 + Ed25519 (seq=${secureEnvelope.seq}).`);
  }
  return secureEnvelope;
}

// Finalisasi Sesi: Hitung Rata-rata BPM & SpO2 dan Simpan ke Database
async function finalizeSession(sessionId, reason = 'completed') {
  if (!activeSession || activeSession.session_id !== sessionId) {
    return null;
  }

  const session = activeSession;
  if (activeSessionTimer) {
    clearTimeout(activeSessionTimer);
    activeSessionTimer = null;
  }

  const samples = session.samples || [];
  const validHrs = samples.map(s => s.heart_rate_bpm).filter(v => typeof v === 'number' && v > 0);
  const validSpo2 = samples.map(s => s.spo2_percent).filter(v => typeof v === 'number' && v > 0);

  const avgHr = validHrs.length > 0 ? Math.round(validHrs.reduce((a, b) => a + b, 0) / validHrs.length) : null;
  const minHr = validHrs.length > 0 ? Math.min(...validHrs) : null;
  const maxHr = validHrs.length > 0 ? Math.max(...validHrs) : null;

  const avgSpo2 = validSpo2.length > 0 ? Math.round(validSpo2.reduce((a, b) => a + b, 0) / validSpo2.length) : null;

  // Analisis Diagnosis Klinis Berdasarkan Rata-rata
  let diagnosis = 'Data Belum Cukup';
  if (avgHr !== null && avgSpo2 !== null) {
    if (avgHr >= 60 && avgHr <= 100 && avgSpo2 >= 95) {
      diagnosis = 'Normal (Tanda Vital Stabil & Optimal)';
    } else if (avgSpo2 < 90) {
      diagnosis = 'Peringatan: Hipoksia Kritis (SpO2 < 90%)';
    } else if (avgHr > 100) {
      diagnosis = 'Peringatan: Takikardia (HR > 100 BPM)';
    } else if (avgHr < 60) {
      diagnosis = 'Peringatan: Bradikardia (HR < 60 BPM)';
    } else {
      diagnosis = 'Perhatian: Observasi Lanjutan Diperlukan';
    }
  }

  const endedAt = new Date().toISOString();
  session.status = reason;
  session.ended_at = endedAt;
  session.avg_heart_rate = avgHr;
  session.avg_spo2 = avgSpo2;
  session.min_heart_rate = minHr;
  session.max_heart_rate = maxHr;
  session.total_samples = Math.max(validHrs.length, validSpo2.length);
  session.diagnosis = diagnosis;

  // Tanda tangan digital Ed25519 atas ringkasan klinis sesi (non-repudiation & tamper-evidence)
  const summaryPayloadForSig = {
    session_id: session.session_id,
    patient_id: session.patient_id,
    device_id: session.device_id,
    duration_seconds: session.duration_seconds || 30,
    started_at: session.started_at,
    ended_at: endedAt,
    avg_heart_rate: avgHr,
    avg_spo2: avgSpo2,
    min_heart_rate: minHr,
    max_heart_rate: maxHr,
    total_samples: session.total_samples,
    diagnosis: diagnosis,
    status: reason
  };
  const signatureEd25519 = cryptoManager.signSessionSummary(summaryPayloadForSig);
  const cryptoAlgorithm = cryptoManager.PROTOCOL_SUITE;

  // Update di memori lokal JSON
  const dbSessionIdx = (db.sessions || []).findIndex(s => s.session_id === session.session_id);
  if (dbSessionIdx !== -1) {
    db.sessions[dbSessionIdx] = {
      ...db.sessions[dbSessionIdx],
      status: reason,
      ended_at: endedAt,
      duration_seconds: session.duration_seconds,
      avg_heart_rate: avgHr,
      avg_spo2: avgSpo2,
      min_heart_rate: minHr,
      max_heart_rate: maxHr,
      total_samples: session.total_samples,
      diagnosis: diagnosis,
      crypto_algorithm: cryptoAlgorithm,
      signature_ed25519: signatureEd25519
    };
  }
  saveDb();

  // Simpan ringkasan rata-rata & tanda tangan Ed25519 ke MySQL
  if (dbPool && isDbConnected) {
    try {
      await dbPool.query(
        `UPDATE sessions SET 
           status = ?, 
           ended_at = ?, 
           duration_seconds = ?, 
           avg_heart_rate = ?, 
           avg_spo2 = ?, 
           min_heart_rate = ?, 
           max_heart_rate = ?, 
           total_samples = ?, 
           diagnosis = ?,
           crypto_algorithm = ?,
           signature_ed25519 = ?
         WHERE session_id = ?`,
        [
          reason,
          new Date(endedAt),
          session.duration_seconds || 30,
          avgHr,
          avgSpo2,
          minHr,
          maxHr,
          session.total_samples,
          diagnosis,
          cryptoAlgorithm,
          signatureEd25519,
          session.session_id
        ]
      );
      console.log(`[+] Ringkasan sesi '${session.session_id}' tersimpan & ditandatangani Ed25519 di MySQL: Avg BPM=${avgHr}, Avg SpO2=${avgSpo2}%, Sampel=${session.total_samples}`);
    } catch (err) {
      console.error('[!] Gagal mengupdate ringkasan sesi di MySQL:', err.message);
    }
  }

  // Kirim perintah STOP terenkripsi ke ESP32 agar kembali ke mode standby
  publishSessionCommand(session.device_id, 'stop');

  const summary = {
    ...summaryPayloadForSig,
    crypto_algorithm: cryptoAlgorithm,
    signature_ed25519: signatureEd25519
  };

  // Broadcast hasil akhir rata-rata dan selesai sesi
  broadcast('session_completed', summary);
  broadcast('session_update', null);

  activeSession = null;

  if (isSimulatorRunning) {
    emitSimulatorStatus(simulatorDeviceId || DEFAULT_DEVICE_ID, 'online', 'Session finished; simulator standby and ready');
  }
  return summary;
}

function emitSimulatorStatus(deviceId, status, detail) {
  const targetDevice = deviceId || DEFAULT_DEVICE_ID;
  const statusTopic = `health/${targetDevice}/status`;
  const payloadObj = {
    device_id: targetDevice,
    status,
    detail
  };
  const envelope = cryptoManager.wrapSimulatorPacket(statusTopic, targetDevice, payloadObj);
  const processed = processIncomingMqttPayload(statusTopic, envelope, { allowSimulatorKey: true });
  if (!processed) {
    handleIncomingStatus(payloadObj, { verified: false, algorithm: cryptoManager.PROTOCOL_SUITE, seq: null });
  }
}

// Simulator Hardware ESP32 + MAX30102 Bawaan (Menggunakan Pipeline Ascon-AEAD128 + Ed25519 Penuh)
function toggleSimulator(enable) {
  if (enable && !isSimulatorRunning) {
    isSimulatorRunning = true;
    simulatorDeviceId = (activeSession && activeSession.device_id) || DEFAULT_DEVICE_ID;
    console.log('[+] Simulator ESP32 MAX30102 DIAKTIFKAN (Mode Enkripsi Ascon-AEAD128 + Tanda Tangan Ed25519)');

    // Kirim status awal online melewati pipeline amplop Ascon + Ed25519
    emitSimulatorStatus(
      simulatorDeviceId,
      activeSession ? 'ready_for_measurement' : 'online',
      activeSession
        ? 'Session active (Ascon-AEAD128 + Ed25519); place finger on MAX30102'
        : 'Device connected (Ascon-AEAD128 + Ed25519); waiting for session authorization'
    );

    simulatorInterval = setInterval(() => {
      if (!activeSession) return;

      // Simulasi fluktuasi denyut nadi dan SpO2 realistis
      const hr = Math.floor(Math.random() * (82 - 72 + 1)) + 72;
      const spo2 = Math.floor(Math.random() * (99 - 96 + 1)) + 96;
      const devId = activeSession.device_id || DEFAULT_DEVICE_ID;
      const vitalsTopic = `health/${devId}/vitals`;

      const simPacket = {
        device_id: devId,
        patient_id: activeSession.patient_id,
        session_id: activeSession.session_id,
        finger_detected: true,
        heart_rate_bpm: hr,
        spo2_percent: spo2,
        hr_valid: true,
        spo2_valid: true,
        timestamp_ms: Date.now()
      };

      // Enkripsi paket simulator dengan Ascon-AEAD128 & tanda tangani dengan Ed25519 lalu verifikasi di server
      const securedEnvelope = cryptoManager.wrapSimulatorPacket(vitalsTopic, devId, simPacket);
      processIncomingMqttPayload(vitalsTopic, securedEnvelope, { allowSimulatorKey: true });
    }, 1200);
  } else if (!enable && isSimulatorRunning) {
    isSimulatorRunning = false;
    clearInterval(simulatorInterval);
    simulatorInterval = null;
    console.log('[-] Simulator ESP32 DIMATIKAN');

    // Kirim status offline agar indikator perangkat di dashboard diperbarui menjadi terputus
    emitSimulatorStatus(
      simulatorDeviceId || DEFAULT_DEVICE_ID,
      'offline',
      'Simulator ESP32 dimatikan'
    );
  }

  broadcast('simulator_status', { enabled: isSimulatorRunning });
}

// REST API Endpoints

// ==================== A. Autentikasi Pengguna ====================

// 1. Login Pengguna
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ success: false, error: 'Username dan password wajib diisi' });
  }

  try {
    const cleanUsername = String(username).trim();
    const user = await findUserByUsername(cleanUsername);

    if (!user) {
      return res.status(401).json({ success: false, error: 'Username atau kata sandi salah' });
    }

    const isValid = verifyPassword(String(password), user.password_hash);
    if (!isValid) {
      return res.status(401).json({ success: false, error: 'Username atau kata sandi salah' });
    }

    const token = createAuthToken(user);
    console.log(`[+] User '${user.username}' (${user.role}) berhasil login.`);
    if (CRYPTO_DEBUG_LOG) {
      console.log(`[AUTH] Ed25519 Auth Token diterbitkan | User: ${user.username} (${user.role}) | Status: VALID`);
      console.log(`       Token: ${token}`);
    }

    return res.json({
      success: true,
      message: 'Login berhasil',
      token,
      user: {
        id: user.id,
        username: user.username,
        full_name: user.full_name,
        role: user.role
      }
    });
  } catch (err) {
    console.error('[!] Error saat proses login:', err.message);
    return res.status(500).json({ success: false, error: 'Terjadi kesalahan sistem saat memproses login' });
  }
});

// 2. Cek Profil & Sesi Aktif Pengguna Saat Ini
app.get('/api/auth/me', authMiddleware, (req, res) => {
  if (CRYPTO_DEBUG_LOG) {
    console.log(`[AUTH] Verifikasi Ed25519 Auth Token -> User: '${req.user.username}' (${req.user.role}) | Alg: ${req.user.alg || 'Ed25519'} | Status: VALID`);
  }
  res.json({
    success: true,
    user: {
      id: req.user.userId,
      username: req.user.username,
      full_name: req.user.fullName,
      role: req.user.role
    }
  });
});

// 3. Logout
app.post('/api/auth/logout', (req, res) => {
  const authHeader = req.headers.authorization;
  const token = (authHeader && authHeader.startsWith('Bearer '))
    ? authHeader.slice(7)
    : (req.query.token || req.headers['x-auth-token']);

  if (token) {
    revokedTokens.add(token);
  }
  res.json({ success: true, message: 'Berhasil logout' });
});

// ==================== B. Manajemen Pengguna (Khusus Admin) ====================

// 4. Daftar Semua Pengguna (Admin Only)
app.get('/api/admin/users', authMiddleware, adminOnlyMiddleware, async (req, res) => {
  try {
    const users = await getAllUsers();
    res.json({ success: true, users });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Gagal memuat daftar pengguna' });
  }
});

// 5. Tambah Pengguna Baru (Admin Only)
app.post('/api/admin/users', authMiddleware, adminOnlyMiddleware, async (req, res) => {
  const { username, password, full_name, role } = req.body;

  if (!username || !password || !full_name) {
    return res.status(400).json({ success: false, error: 'Username, password, dan nama lengkap wajib diisi' });
  }

  const cleanUsername = String(username).trim().toLowerCase();
  if (!/^[a-z0-9_]{3,30}$/.test(cleanUsername)) {
    return res.status(400).json({
      success: false,
      error: 'Username harus 3-30 karakter alfanumerik (huruf kecil, angka, garis bawah)'
    });
  }

  if (String(password).length < 6) {
    return res.status(400).json({ success: false, error: 'Password minimal 6 karakter' });
  }

  const cleanFullName = String(full_name).trim();
  const targetRole = role === 'admin' ? 'admin' : 'operator';

  try {
    const existing = await findUserByUsername(cleanUsername);
    if (existing) {
      return res.status(400).json({ success: false, error: `Username '${cleanUsername}' sudah terdaftar` });
    }

    const newUser = await createUser({
      username: cleanUsername,
      password: String(password),
      fullName: cleanFullName,
      role: targetRole
    });

    console.log(`[+] User baru '${newUser.username}' (${newUser.role}) berhasil didaftarkan oleh admin '${req.user.username}'.`);
    res.json({
      success: true,
      message: 'Pengguna baru berhasil ditambahkan ke database',
      user: newUser
    });
  } catch (err) {
    console.error('[!] Gagal membuat user:', err.message);
    res.status(500).json({ success: false, error: 'Gagal menyimpan pengguna baru ke database' });
  }
});

// 6. Hapus Pengguna (Admin Only)
app.delete('/api/admin/users/:id', authMiddleware, adminOnlyMiddleware, async (req, res) => {
  const targetId = parseInt(req.params.id, 10);
  if (isNaN(targetId)) {
    return res.status(400).json({ success: false, error: 'ID pengguna tidak valid' });
  }

  if (req.user.userId === targetId) {
    return res.status(400).json({ success: false, error: 'Tidak dapat menghapus akun Anda sendiri yang sedang aktif' });
  }

  try {
    const deleted = await deleteUser(targetId);
    if (!deleted) {
      return res.status(404).json({ success: false, error: 'Pengguna tidak ditemukan' });
    }
    console.log(`[-] User ID ${targetId} berhasil dihapus oleh admin '${req.user.username}'.`);
    res.json({ success: true, message: 'Pengguna berhasil dihapus dari database' });
  } catch (err) {
    console.error('[!] Gagal menghapus user:', err.message);
    res.status(500).json({ success: false, error: 'Gagal menghapus pengguna dari database' });
  }
});

// ==================== C. Telemetri & Sesi Perangkat ====================

// 7. Daftar Pasien beserta jumlah sesi & identitas lengkap
app.get('/api/patients', async (req, res) => {
  if (dbPool && isDbConnected) {
    try {
      const [rows] = await dbPool.query(`
        SELECT p.patient_id, p.nik, p.display_name, p.birth_place, p.birth_date, p.birth_year,
               p.gender, p.blood_type, p.address, p.village_district, p.city_province,
               p.religion, p.marital_status, p.occupation, p.phone, p.created_at,
               COUNT(s.session_id) AS total_sessions,
               MAX(COALESCE(s.ended_at, s.started_at)) AS last_session_at
        FROM patients p
        LEFT JOIN sessions s ON s.patient_id = p.patient_id
        GROUP BY p.patient_id, p.nik, p.display_name, p.birth_place, p.birth_date, p.birth_year,
                 p.gender, p.blood_type, p.address, p.village_district, p.city_province,
                 p.religion, p.marital_status, p.occupation, p.phone, p.created_at
        ORDER BY p.created_at DESC, p.patient_id ASC
      `);
      return res.json({ success: true, patients: rows });
    } catch (err) {
      console.warn('[!] Gagal membaca data pasien dari MySQL, fallback ke lokal:', err.message);
    }
  }

  const sessions = db.sessions || [];
  const enriched = (db.patients || []).map(p => {
    const pSessions = sessions.filter(s => s.patient_id === p.patient_id);
    const last = pSessions.length > 0 ? pSessions[pSessions.length - 1] : null;
    return {
      ...p,
      total_sessions: pSessions.length,
      last_session_at: last ? (last.ended_at || last.started_at || null) : null
    };
  });
  res.json({ success: true, patients: enriched });
});

// 7b. Tambah Pasien Baru (Data Diri Lengkap sesuai KTP)
app.post('/api/patients', authMiddleware, async (req, res) => {
  const {
    patient_id,
    nik,
    display_name,
    birth_place,
    birth_date,
    birth_year,
    gender,
    blood_type,
    address,
    village_district,
    city_province,
    religion,
    marital_status,
    occupation,
    phone
  } = req.body;

  const cleanName = String(display_name || '').trim();
  const cleanNik = String(nik || '').trim().replace(/\s+/g, '');
  const cleanBirthPlace = String(birth_place || '').trim();
  const cleanBirthDate = String(birth_date || '').trim();
  const cleanGender = String(gender || '').trim();
  const cleanBlood = String(blood_type || '').trim();
  const cleanAddress = String(address || '').trim();
  const cleanVillage = String(village_district || '').trim();
  const cleanCity = String(city_province || '').trim();
  const cleanReligion = String(religion || '').trim();
  const cleanMarital = String(marital_status || '').trim();
  const cleanOccupation = String(occupation || '').trim();
  const cleanPhone = String(phone || '').trim();

  if (!cleanName) {
    return res.status(400).json({ success: false, error: 'Nama lengkap wajib diisi' });
  }
  if (cleanNik && !/^[0-9]{8,20}$/.test(cleanNik)) {
    return res.status(400).json({ success: false, error: 'NIK harus berupa angka (minimal 8 digit, standar KTP 16 digit)' });
  }

  let cleanId = String(patient_id || '').trim().toLowerCase();
  if (!cleanId) {
    const slug = cleanName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 14) || 'pasien';
    cleanId = `${slug}-${String(Date.now()).slice(-5)}`;
  }
  if (!/^[a-z0-9_-]{3,40}$/.test(cleanId)) {
    return res.status(400).json({ success: false, error: 'ID pasien harus 3-40 karakter (huruf kecil, angka, - atau _)' });
  }

  let parsedYear = null;
  if (cleanBirthDate && /^\d{4}-\d{2}-\d{2}$/.test(cleanBirthDate)) {
    parsedYear = parseInt(cleanBirthDate.slice(0, 4), 10);
  } else if (birth_year !== undefined && birth_year !== null && String(birth_year).trim() !== '') {
    parsedYear = parseInt(birth_year, 10);
  }
  if (parsedYear !== null && (isNaN(parsedYear) || parsedYear < 1900 || parsedYear > new Date().getFullYear())) {
    return res.status(400).json({ success: false, error: 'Tanggal atau tahun lahir tidak valid' });
  }

  if ((db.patients || []).some(p => p.patient_id.toLowerCase() === cleanId)) {
    return res.status(400).json({ success: false, error: `ID pasien '${cleanId}' sudah terdaftar` });
  }

  const record = {
    patient_id: cleanId,
    nik: cleanNik || null,
    display_name: cleanName,
    birth_place: cleanBirthPlace || null,
    birth_date: cleanBirthDate || null,
    birth_year: parsedYear,
    gender: cleanGender || null,
    blood_type: cleanBlood || null,
    address: cleanAddress || null,
    village_district: cleanVillage || null,
    city_province: cleanCity || null,
    religion: cleanReligion || null,
    marital_status: cleanMarital || null,
    occupation: cleanOccupation || null,
    phone: cleanPhone || null,
    created_at: new Date().toISOString()
  };

  if (dbPool && isDbConnected) {
    try {
      await dbPool.query(
        `INSERT INTO patients (
           patient_id, nik, display_name, birth_place, birth_date, birth_year,
           gender, blood_type, address, village_district, city_province,
           religion, marital_status, occupation, phone
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          record.patient_id, record.nik, record.display_name, record.birth_place, record.birth_date, record.birth_year,
          record.gender, record.blood_type, record.address, record.village_district, record.city_province,
          record.religion, record.marital_status, record.occupation, record.phone
        ]
      );
    } catch (err) {
      if (err && err.code === 'ER_DUP_ENTRY') {
        return res.status(400).json({ success: false, error: `ID pasien '${cleanId}' sudah terdaftar` });
      }
      console.error('[!] Gagal menyimpan pasien ke MySQL:', err.message);
      return res.status(500).json({ success: false, error: 'Gagal menyimpan pasien ke database' });
    }
  }

  db.patients = db.patients || [];
  db.patients.push(record);
  saveDb();

  res.json({ success: true, message: 'Data pasien baru berhasil disimpan', patient: record });
});

// 7b2. Edit / Perbarui Data Diri Pasien (Data Diri Lengkap sesuai KTP)
app.put('/api/patients/:patientId', authMiddleware, async (req, res) => {
  const targetId = String(req.params.patientId || '').trim();
  if (!targetId) {
    return res.status(400).json({ success: false, error: 'ID pasien wajib diisi' });
  }

  const {
    nik,
    display_name,
    birth_place,
    birth_date,
    birth_year,
    gender,
    blood_type,
    address,
    village_district,
    city_province,
    religion,
    marital_status,
    occupation,
    phone
  } = req.body;

  const cleanName = String(display_name || '').trim();
  const cleanNik = String(nik || '').trim().replace(/\s+/g, '');
  const cleanBirthPlace = String(birth_place || '').trim();
  const cleanBirthDate = String(birth_date || '').trim();
  const cleanGender = String(gender || '').trim();
  const cleanBlood = String(blood_type || '').trim();
  const cleanAddress = String(address || '').trim();
  const cleanVillage = String(village_district || '').trim();
  const cleanCity = String(city_province || '').trim();
  const cleanReligion = String(religion || '').trim();
  const cleanMarital = String(marital_status || '').trim();
  const cleanOccupation = String(occupation || '').trim();
  const cleanPhone = String(phone || '').trim();

  if (!cleanName) {
    return res.status(400).json({ success: false, error: 'Nama lengkap wajib diisi' });
  }
  if (cleanNik && !/^[0-9]{8,20}$/.test(cleanNik)) {
    return res.status(400).json({ success: false, error: 'NIK harus berupa angka (minimal 8 digit, standar KTP 16 digit)' });
  }

  let parsedYear = null;
  if (cleanBirthDate && /^\d{4}-\d{2}-\d{2}$/.test(cleanBirthDate)) {
    parsedYear = parseInt(cleanBirthDate.slice(0, 4), 10);
  } else if (birth_year !== undefined && birth_year !== null && String(birth_year).trim() !== '') {
    parsedYear = parseInt(birth_year, 10);
  }
  if (parsedYear !== null && (isNaN(parsedYear) || parsedYear < 1900 || parsedYear > new Date().getFullYear())) {
    return res.status(400).json({ success: false, error: 'Tanggal atau tahun lahir tidak valid' });
  }

  const updatedFields = {
    nik: cleanNik || null,
    display_name: cleanName,
    birth_place: cleanBirthPlace || null,
    birth_date: cleanBirthDate || null,
    birth_year: parsedYear,
    gender: cleanGender || null,
    blood_type: cleanBlood || null,
    address: cleanAddress || null,
    village_district: cleanVillage || null,
    city_province: cleanCity || null,
    religion: cleanReligion || null,
    marital_status: cleanMarital || null,
    occupation: cleanOccupation || null,
    phone: cleanPhone || null
  };

  let foundInDb = false;
  let createdAt = new Date().toISOString();

  if (dbPool && isDbConnected) {
    try {
      const [rows] = await dbPool.query(
        'SELECT patient_id, created_at FROM patients WHERE patient_id = ? LIMIT 1',
        [targetId]
      );
      if (rows && rows.length > 0) {
        foundInDb = true;
        if (rows[0].created_at) {
          createdAt = new Date(rows[0].created_at).toISOString();
        }
        await dbPool.query(
          `UPDATE patients SET
             nik = ?, display_name = ?, birth_place = ?, birth_date = ?, birth_year = ?,
             gender = ?, blood_type = ?, address = ?, village_district = ?, city_province = ?,
             religion = ?, marital_status = ?, occupation = ?, phone = ?
           WHERE patient_id = ?`,
          [
            updatedFields.nik, updatedFields.display_name, updatedFields.birth_place, updatedFields.birth_date, updatedFields.birth_year,
            updatedFields.gender, updatedFields.blood_type, updatedFields.address, updatedFields.village_district, updatedFields.city_province,
            updatedFields.religion, updatedFields.marital_status, updatedFields.occupation, updatedFields.phone,
            targetId
          ]
        );
      }
    } catch (err) {
      console.error('[!] Gagal memperbarui pasien di MySQL:', err.message);
      return res.status(500).json({ success: false, error: 'Gagal memperbarui data pasien di database' });
    }
  }

  db.patients = db.patients || [];
  const idx = db.patients.findIndex(p => p.patient_id === targetId);
  if (idx !== -1) {
    createdAt = db.patients[idx].created_at || createdAt;
    db.patients[idx] = {
      ...db.patients[idx],
      ...updatedFields,
      patient_id: targetId,
      created_at: createdAt
    };
    saveDb();
    foundInDb = true;
  } else if (foundInDb) {
    db.patients.push({
      patient_id: targetId,
      ...updatedFields,
      created_at: createdAt
    });
    saveDb();
  }

  if (!foundInDb) {
    return res.status(404).json({ success: false, error: 'Pasien tidak ditemukan' });
  }

  const patient = {
    patient_id: targetId,
    ...updatedFields,
    created_at: createdAt
  };
  res.json({ success: true, message: 'Data pasien berhasil diperbarui', patient });
});

// 7c. Hapus Pasien
app.delete('/api/patients/:patientId', authMiddleware, async (req, res) => {
  const targetId = String(req.params.patientId || '').trim();
  if (!targetId) {
    return res.status(400).json({ success: false, error: 'ID pasien wajib diisi' });
  }
  if (activeSession && activeSession.patient_id === targetId) {
    return res.status(400).json({ success: false, error: 'Pasien sedang menjalani sesi pengukuran aktif' });
  }

  let deleted = false;
  if (dbPool && isDbConnected) {
    try {
      const [result] = await dbPool.query('DELETE FROM patients WHERE patient_id = ?', [targetId]);
      deleted = result.affectedRows > 0;
    } catch (err) {
      console.error('[!] Gagal menghapus pasien di MySQL:', err.message);
      return res.status(500).json({ success: false, error: 'Gagal menghapus pasien dari database' });
    }
  }

  const idx = (db.patients || []).findIndex(p => p.patient_id === targetId);
  if (idx !== -1) {
    db.patients.splice(idx, 1);
    db.sessions = (db.sessions || []).filter(s => s.patient_id !== targetId);
    db.measurements = (db.measurements || []).filter(m => m.patient_id !== targetId);
    saveDb();
    deleted = true;
  }

  if (!deleted) {
    return res.status(404).json({ success: false, error: 'Pasien tidak ditemukan' });
  }
  res.json({ success: true, message: 'Pasien dan riwayat terkait berhasil dihapus' });
});

// 8. Status Sesi Aktif
app.get('/api/sessions/active', (req, res) => {
  res.json({ success: true, session: getPublicActiveSession() });
});

// 9. Mulai Sesi Pengambilan Data Baru (Kirim Perintah ke ESP32 & Jadwalkan Hitung Rata-Rata)
app.post('/api/sessions/start', authMiddleware, async (req, res) => {
  const { patient_id, device_id, duration_seconds } = req.body;
  const targetDevice = device_id || DEFAULT_DEVICE_ID;
  const duration = Math.max(5, Math.min(300, parseInt(duration_seconds, 10) || 30)); // 5s s.d 300s, default 30s

  // Jika ada sesi aktif sebelumnya yang belum selesai, tuntaskan dulu
  if (activeSession) {
    await finalizeSession(activeSession.session_id, 'cancelled');
  }

  // Verifikasi pasien ada di database
  const patient = db.patients.find(p => p.patient_id === patient_id);
  if (!patient) {
    return res.status(400).json({ success: false, error: 'Pasien tidak ditemukan di database' });
  }

  const sessionId = `session-${Date.now()}`;
  activeSession = {
    session_id: sessionId,
    patient_id: patient.patient_id,
    device_id: targetDevice,
    duration_seconds: duration,
    status: 'authorized',
    started_at: new Date().toISOString(),
    samples: []
  };

  db.sessions.push({
    session_id: activeSession.session_id,
    patient_id: activeSession.patient_id,
    device_id: activeSession.device_id,
    duration_seconds: duration,
    status: 'authorized',
    started_at: activeSession.started_at
  });
  saveDb();

  // Simpan record sesi baru ke MySQL jika terhubung
  if (dbPool && isDbConnected) {
    try {
      await dbPool.query(
        `INSERT INTO sessions (session_id, patient_id, device_id, duration_seconds, status, started_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
        [activeSession.session_id, activeSession.patient_id, activeSession.device_id, duration, 'authorized', new Date(activeSession.started_at)]
      );
    } catch (err) {
      console.error('[!] Gagal menyimpan sesi ke MySQL:', err.message);
    }
  }

  // Jadwalkan otomatis penghitungan rata-rata dan penyelesaian sesi setelah 'duration' detik
  if (activeSessionTimer) clearTimeout(activeSessionTimer);
  activeSessionTimer = setTimeout(async () => {
    console.log(`[i] Durasi sesi ${duration} detik tercapai untuk ${sessionId}. Menghitung rata-rata vital pasien...`);
    await finalizeSession(sessionId, 'completed');
  }, duration * 1000);

  // Kirim perintah MQTT ke ESP32 agar mulai mengambil data MAX30102
  publishSessionCommand(targetDevice, 'authorized', sessionId, patient.patient_id, duration);

  if (isSimulatorRunning) {
    simulatorDeviceId = targetDevice;
    emitSimulatorStatus(targetDevice, 'ready_for_measurement', 'Session active (Ascon-AEAD128 + Ed25519); place finger on MAX30102');
  }

  const sessionPayload = getPublicActiveSession();

  broadcast('session_update', sessionPayload);
  res.json({ success: true, message: `Pengambilan data dimulai selama ${duration} detik`, session: sessionPayload });
});

// 10. Hentikan Sesi Manual Lebih Awal (dan tetap hitung rata-rata data yang sudah masuk)
app.post('/api/sessions/stop', authMiddleware, async (req, res) => {
  if (activeSession) {
    const summary = await finalizeSession(activeSession.session_id, 'completed');
    return res.json({ success: true, message: 'Sesi dihentikan dan data telah dirata-ratakan', summary });
  }
  res.json({ success: true, message: 'Tidak ada sesi aktif yang berjalan' });
});

// 11. Riwayat Sesi & Rata-rata Pengukuran (mendukung filter per pasien via ?patient_id=)
app.get('/api/sessions/history', async (req, res) => {
  const limit = parseInt(req.query.limit, 10) || 50;
  const patientId = req.query.patient_id ? String(req.query.patient_id).trim() : '';

  if (dbPool && isDbConnected) {
    try {
      const sql = patientId
        ? `SELECT s.*, p.display_name
           FROM sessions s
           LEFT JOIN patients p ON s.patient_id = p.patient_id
           WHERE s.patient_id = ?
           ORDER BY s.started_at DESC
           LIMIT ?`
        : `SELECT s.*, p.display_name
           FROM sessions s
           LEFT JOIN patients p ON s.patient_id = p.patient_id
           ORDER BY s.started_at DESC
           LIMIT ?`;
      const params = patientId ? [patientId, limit] : [limit];
      const [rows] = await dbPool.query(sql, params);
      return res.json({ success: true, count: rows.length, sessions: rows });
    } catch (err) {
      console.warn('[!] Gagal membaca riwayat sesi dari MySQL, fallback ke lokal:', err.message);
    }
  }

  let list = [...(db.sessions || [])].reverse();
  if (patientId) {
    list = list.filter(s => s.patient_id === patientId);
  }
  list = list.slice(0, limit).map(s => {
    const p = (db.patients || []).find(pt => pt.patient_id === s.patient_id);
    return { ...s, display_name: p ? p.display_name : s.display_name };
  });
  res.json({ success: true, count: list.length, sessions: list });
});

// 11b. Riwayat Pengukuran Mentah (mendukung filter ?patient_id= dan ?session_id=)
app.get('/api/measurements', async (req, res) => {
  const limit = parseInt(req.query.limit, 10) || 50;
  const patientId = req.query.patient_id ? String(req.query.patient_id).trim() : '';
  const sessionId = req.query.session_id ? String(req.query.session_id).trim() : '';

  if (dbPool && isDbConnected) {
    try {
      const clauses = [];
      const params = [];
      if (patientId) {
        clauses.push('patient_id = ?');
        params.push(patientId);
      }
      if (sessionId) {
        clauses.push('session_id = ?');
        params.push(sessionId);
      }
      const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
      params.push(limit);

      const [rows] = await dbPool.query(
        `SELECT id, session_id, patient_id, device_id, heart_rate_bpm, spo2_percent,
                finger_detected, hr_valid, spo2_valid, crypto_verified, packet_seq, measured_at
         FROM measurements
         ${whereSql}
         ORDER BY id DESC
         LIMIT ?`,
        params
      );
      const measurements = rows.map(r => ({
        id: r.id,
        session_id: r.session_id,
        patient_id: r.patient_id,
        device_id: r.device_id,
        heart_rate_bpm: r.heart_rate_bpm,
        spo2_percent: r.spo2_percent,
        finger_detected: Boolean(r.finger_detected),
        hr_valid: Boolean(r.hr_valid),
        spo2_valid: Boolean(r.spo2_valid),
        crypto_verified: Boolean(r.crypto_verified),
        packet_seq: r.packet_seq ?? null,
        measured_at: r.measured_at ? new Date(r.measured_at).toISOString() : new Date().toISOString()
      }));
      return res.json({ success: true, count: measurements.length, measurements });
    } catch (err) {
      console.warn('[!] Gagal query measurements dari MySQL, fallback ke lokal:', err.message);
    }
  }

  let list = [...(db.measurements || [])].reverse();
  if (patientId) list = list.filter(m => m.patient_id === patientId);
  if (sessionId) list = list.filter(m => m.session_id === sessionId);
  list = list.slice(0, limit);
  res.json({ success: true, count: list.length, measurements: list });
});

// 12. Kontrol Sakelar Simulator
app.post('/api/simulator/toggle', authMiddleware, (req, res) => {
  const { enabled } = req.body;
  toggleSimulator(Boolean(enabled));
  res.json({ success: true, simulator_enabled: isSimulatorRunning });
});

// ==================== D. Keamanan Kriptografi (Ascon-AEAD128 & Ed25519) ====================

// 13. Status & Statistik Kriptografi Aktif
app.get('/api/crypto/status', authMiddleware, (req, res) => {
  res.json({
    success: true,
    crypto: cryptoManager.getStatus()
  });
});

// 14. Verifikasi Tanda Tangan Digital Ed25519 atas Ringkasan Sesi Tersimpan
app.get('/api/sessions/:sessionId/verify', authMiddleware, async (req, res) => {
  const sessionId = String(req.params.sessionId || '').trim();
  if (!sessionId) {
    return res.status(400).json({ success: false, error: 'session_id wajib diisi' });
  }

  let record = null;
  if (dbPool && isDbConnected) {
    try {
      const [rows] = await dbPool.query('SELECT * FROM sessions WHERE session_id = ? LIMIT 1', [sessionId]);
      if (rows && rows.length > 0) record = rows[0];
    } catch (err) {
      console.warn('[!] Gagal membaca sesi dari MySQL untuk verifikasi:', err.message);
    }
  }
  if (!record) {
    record = (db.sessions || []).find(s => s.session_id === sessionId) || null;
  }

  if (!record) {
    return res.status(404).json({ success: false, error: `Sesi '${sessionId}' tidak ditemukan` });
  }

  if (!record.signature_ed25519) {
    return res.json({
      success: true,
      session_id: sessionId,
      signed: false,
      valid: false,
      reason: 'Sesi ini belum memiliki tanda tangan digital Ed25519'
    });
  }

  const valid = cryptoManager.verifySessionSummary(record, record.signature_ed25519);
  if (CRYPTO_DEBUG_LOG) {
    console.log(`[AUDIT] Verifikasi Sesi '${sessionId}' | Alg: ${record.crypto_algorithm || cryptoManager.PROTOCOL_SUITE} | Status: ${valid ? 'VALID' : 'INVALID'}`);
    console.log(`        Signature (Ed25519): ${record.signature_ed25519}`);
  }
  res.json({
    success: true,
    session_id: sessionId,
    signed: true,
    valid,
    crypto_algorithm: record.crypto_algorithm || cryptoManager.PROTOCOL_SUITE,
    server_public_key_hex: cryptoManager.serverKeys.publicKeyHex,
    signature_ed25519: record.signature_ed25519
  });
});

// WebSocket Connection Handler
wss.on('connection', (ws) => {
  // Kirim status awal ke browser yang baru tersambung
  ws.send(JSON.stringify({
    type: 'init',
    data: {
      mqtt_connected: isMqttConnected,
      active_session: getPublicActiveSession(),
      simulator_enabled: isSimulatorRunning,
      device_status: lastDeviceStatus,
      crypto: {
        protocol_suite: cryptoManager.PROTOCOL_SUITE,
        enforced: cryptoManager.enforceCrypto,
        server_public_key_hex: cryptoManager.serverKeys.publicKeyHex
      }
    }
  }));
});

// Jalankan Server
server.listen(PORT, async () => {
  console.log('================================================================');
  console.log(`[+] HealthGuard IoT Dashboard berjalan di http://localhost:${PORT}`);
  console.log(`[+] WebSocket Server aktif di ws://localhost:${PORT}/ws`);
  console.log(`[+] Kriptografi Aktif: ${cryptoManager.PROTOCOL_SUITE} (Enforce=${cryptoManager.enforceCrypto}, DebugLog=${CRYPTO_DEBUG_LOG})`);
  console.log(`[+] Server Ed25519 Public Key: ${cryptoManager.serverKeys.publicKeyHex}`);
  console.log('================================================================');
  initMqtt();
  await initDatabase();
});
