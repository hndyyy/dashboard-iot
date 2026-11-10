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

// Session Token Store In-Memory
const authTokens = new Map();

function createAuthToken(user) {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + 24 * 60 * 60 * 1000; // Berlaku 24 jam
  authTokens.set(token, {
    userId: user.id,
    username: user.username,
    fullName: user.full_name,
    role: user.role,
    expiresAt
  });
  return token;
}

function verifyToken(token) {
  if (!token) return null;
  const session = authTokens.get(token);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    authTokens.delete(token);
    return null;
  }
  return session;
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
        display_name VARCHAR(128) NOT NULL,
        birth_year INT,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    `);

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
        status ENUM('authorized','completed','cancelled','expired') NOT NULL,
        started_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        ended_at TIMESTAMP NULL,
        FOREIGN KEY (patient_id) REFERENCES patients(patient_id) ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    `);

    // Migrasi kolom ringkasan jika tabel sessions sudah ada sebelumnya
    const sessionCols = [
      ['duration_seconds', 'INT NOT NULL DEFAULT 30'],
      ['avg_heart_rate', 'INT NULL'],
      ['avg_spo2', 'INT NULL'],
      ['min_heart_rate', 'INT NULL'],
      ['max_heart_rate', 'INT NULL'],
      ['total_samples', 'INT NOT NULL DEFAULT 0'],
      ['diagnosis', 'VARCHAR(128) NULL']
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
        measured_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
    `);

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
    const [rows] = await dbPool.query('SELECT patient_id, display_name, birth_year, created_at FROM patients ORDER BY patient_id ASC');
    if (rows && rows.length > 0) {
      db.patients = rows.map(r => ({
        patient_id: r.patient_id,
        display_name: r.display_name,
        birth_year: r.birth_year,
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
    try {
      const payloadStr = message.toString();
      const data = JSON.parse(payloadStr);

      if (topic.endsWith('/vitals')) {
        handleIncomingVitals(data);
      } else if (topic.endsWith('/status')) {
        handleIncomingStatus(data);
      }
    } catch (e) {
      console.error('[!] Error mem-parsing payload MQTT:', e.message);
    }
  });
}

// Validasi & Simpan Telemetri Vitals (Wajib sesuai aturan validasi)
function handleIncomingVitals(data) {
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
        `INSERT INTO measurements (session_id, patient_id, device_id, heart_rate_bpm, spo2_percent, finger_detected, hr_valid, spo2_valid, measured_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          measurement.session_id,
          measurement.patient_id,
          measurement.device_id,
          measurement.heart_rate_bpm,
          measurement.spo2_percent,
          measurement.finger_detected ? 1 : 0,
          measurement.hr_valid ? 1 : 0,
          measurement.spo2_valid ? 1 : 0,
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
function handleIncomingStatus(data) {
  console.log(`[i] Status ESP32 [${data.device_id}]: ${data.status} - ${data.detail}`);
  broadcast('status', data);

  // Jika ESP32 melaporkan durasi pengukuran telah selesai (completed), tuntaskan sesi & rata-rata
  if (data && data.status === 'completed' && activeSession && activeSession.device_id === data.device_id) {
    finalizeSession(activeSession.session_id, 'completed');
  }
}

// Kirim Otorisasi Sesi ke ESP32 via MQTT (health/device01/session)
function publishSessionCommand(deviceId, status, sessionId, patientId, durationSeconds = 30) {
  const topic = `health/${deviceId}/session`;
  let payload;

  if (status === 'authorized') {
    payload = JSON.stringify({
      status: 'authorized',
      session_id: sessionId,
      patient_id: patientId,
      duration_seconds: durationSeconds
    });
  } else {
    payload = JSON.stringify({ status: 'stop' });
  }

  if (mqttClient && isMqttConnected) {
    mqttClient.publish(topic, payload, { qos: 1 }, (err) => {
      if (err) console.error('[!] Gagal mempublikasikan sesi ke MQTT:', err);
      else console.log(`[+] Pesan sesi '${status}' (Durasi: ${durationSeconds}s) terkirim ke topik: ${topic}`);
    });
  } else {
    console.log(`[i] [Simulator/Lokal] Pesan sesi '${status}' diproses secara internal.`);
  }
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
      diagnosis: diagnosis
    };
  }
  saveDb();

  // Simpan ringkasan rata-rata ke MySQL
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
           diagnosis = ? 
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
          session.session_id
        ]
      );
      console.log(`[+] Ringkasan sesi '${session.session_id}' tersimpan di MySQL: Avg BPM=${avgHr}, Avg SpO2=${avgSpo2}%, Sampel=${session.total_samples}`);
    } catch (err) {
      console.error('[!] Gagal mengupdate ringkasan sesi di MySQL:', err.message);
    }
  }

  // Kirim perintah STOP ke ESP32 agar kembali ke mode standby
  publishSessionCommand(session.device_id, 'stop');

  const summary = {
    session_id: session.session_id,
    patient_id: session.patient_id,
    device_id: session.device_id,
    duration_seconds: session.duration_seconds || 30,
    started_at: session.started_at,
    ended_at: session.ended_at,
    avg_heart_rate: avgHr,
    avg_spo2: avgSpo2,
    min_heart_rate: minHr,
    max_heart_rate: maxHr,
    total_samples: session.total_samples,
    diagnosis: diagnosis,
    status: reason
  };

  // Broadcast hasil akhir rata-rata dan selesai sesi
  broadcast('session_completed', summary);
  broadcast('session_update', null);

  activeSession = null;
  return summary;
}

// Simulator Hardware ESP32 + MAX30102 Bawaan
function toggleSimulator(enable) {
  if (enable && !isSimulatorRunning) {
    isSimulatorRunning = true;
    console.log('[+] Simulator ESP32 MAX30102 DIAKTIFKAN');

    // Kirim status awal online
    broadcast('status', {
      device_id: DEFAULT_DEVICE_ID,
      status: activeSession ? 'ready_for_measurement' : 'online',
      detail: activeSession ? 'Session active; place finger on MAX30102' : 'Device connected; waiting for session authorization'
    });

    simulatorInterval = setInterval(() => {
      if (!activeSession) return;

      // Simulasi fluktuasi denyut nadi dan SpO2 realistis
      const hr = Math.floor(Math.random() * (82 - 72 + 1)) + 72;
      const spo2 = Math.floor(Math.random() * (99 - 96 + 1)) + 96;

      const simPacket = {
        device_id: activeSession.device_id || DEFAULT_DEVICE_ID,
        patient_id: activeSession.patient_id,
        session_id: activeSession.session_id,
        finger_detected: true,
        heart_rate_bpm: hr,
        spo2_percent: spo2,
        hr_valid: true,
        spo2_valid: true,
        timestamp_ms: Date.now()
      };

      handleIncomingVitals(simPacket);
    }, 1200);
  } else if (!enable && isSimulatorRunning) {
    isSimulatorRunning = false;
    clearInterval(simulatorInterval);
    simulatorInterval = null;
    console.log('[-] Simulator ESP32 DIMATIKAN');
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
    authTokens.delete(token);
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

// 7. Daftar Pasien (Sesuai schema.sql)
app.get('/api/patients', async (req, res) => {
  if (dbPool && isDbConnected) {
    try {
      const [rows] = await dbPool.query('SELECT patient_id, display_name, birth_year, created_at FROM patients ORDER BY patient_id ASC');
      return res.json({ success: true, patients: rows });
    } catch (err) {
      console.warn('[!] Gagal membaca data pasien dari MySQL, fallback ke lokal:', err.message);
    }
  }
  res.json({ success: true, patients: db.patients });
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

// 11. Riwayat Sesi & Rata-rata Pengukuran
app.get('/api/sessions/history', async (req, res) => {
  const limit = parseInt(req.query.limit, 10) || 20;

  if (dbPool && isDbConnected) {
    try {
      const [rows] = await dbPool.query(
        `SELECT s.*, p.display_name 
         FROM sessions s
         LEFT JOIN patients p ON s.patient_id = p.patient_id
         ORDER BY s.started_at DESC
         LIMIT ?`,
        [limit]
      );
      return res.json({ success: true, count: rows.length, sessions: rows });
    } catch (err) {
      console.warn('[!] Gagal membaca riwayat sesi dari MySQL, fallback ke lokal:', err.message);
    }
  }

  const list = [...(db.sessions || [])].reverse().slice(0, limit);
  res.json({ success: true, count: list.length, sessions: list });
});

// 11. Riwayat Pengukuran
app.get('/api/measurements', async (req, res) => {
  const limit = parseInt(req.query.limit, 10) || 50;

  if (dbPool && isDbConnected) {
    try {
      const [rows] = await dbPool.query(
        `SELECT id, session_id, patient_id, device_id, heart_rate_bpm, spo2_percent,
                finger_detected, hr_valid, spo2_valid, measured_at
         FROM measurements
         ORDER BY id DESC
         LIMIT ?`,
        [limit]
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
        measured_at: r.measured_at ? new Date(r.measured_at).toISOString() : new Date().toISOString()
      }));
      return res.json({ success: true, count: measurements.length, measurements });
    } catch (err) {
      console.warn('[!] Gagal query measurements dari MySQL, fallback ke lokal:', err.message);
    }
  }

  const list = db.measurements.slice(-limit).reverse();
  res.json({ success: true, count: list.length, measurements: list });
});

// 12. Kontrol Sakelar Simulator
app.post('/api/simulator/toggle', authMiddleware, (req, res) => {
  const { enabled } = req.body;
  toggleSimulator(Boolean(enabled));
  res.json({ success: true, simulator_enabled: isSimulatorRunning });
});

// WebSocket Connection Handler
wss.on('connection', (ws) => {
  // Kirim status awal ke browser yang baru tersambung
  ws.send(JSON.stringify({
    type: 'init',
    data: {
      mqtt_connected: isMqttConnected,
      active_session: getPublicActiveSession(),
      simulator_enabled: isSimulatorRunning
    }
  }));
});

// Jalankan Server
server.listen(PORT, async () => {
  console.log('================================================================');
  console.log(`[+] HealthGuard IoT Dashboard berjalan di http://localhost:${PORT}`);
  console.log(`[+] WebSocket Server aktif di ws://localhost:${PORT}/ws`);
  console.log('================================================================');
  initMqtt();
  await initDatabase();
});
