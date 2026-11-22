-- HealthGuard IoT - Database Schema for MariaDB / MySQL
CREATE DATABASE IF NOT EXISTS healthguard;
USE healthguard;

-- 1. Tabel Pasien (Identitas KTP & Master Subjek)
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

-- 2. Tabel Sesi Otorisasi Perangkat & Pasien (dengan Ringkasan Rata-rata)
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

-- 3. Tabel Riwayat Pengukuran MAX30102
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

-- 4. Tabel Pengguna (Admin & Operator)
CREATE TABLE IF NOT EXISTS users (
  id INT AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(64) UNIQUE NOT NULL,
  password_hash VARCHAR(255) NOT NULL,
  full_name VARCHAR(128) NOT NULL,
  role ENUM('admin', 'operator') NOT NULL DEFAULT 'operator',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Inisialisasi Data Pasien Demo
INSERT INTO patients (patient_id, display_name, birth_year)
VALUES 
  ('patient001', 'Pasien Demo 001', 1998),
  ('patient002', 'Pasien Demo 002', 2001)
ON DUPLICATE KEY UPDATE display_name = VALUES(display_name);
