# 🩺 Sistem Pemantauan BPM & SpO2 (HealthGuard IoT)

![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-v22-339933?logo=node.js&logoColor=white)
![Express](https://img.shields.io/badge/Express-5.x-000000?logo=express&logoColor=white)
![MQTT](https://img.shields.io/badge/MQTT-Mosquitto%20v2-660066?logo=eclipse-mosquitto&logoColor=white)
![MariaDB](https://img.shields.io/badge/Database-MariaDB%2011-003545?logo=mariadb&logoColor=white)
![ESP32](https://img.shields.io/badge/Hardware-ESP32%20%2B%20MAX30102-E7352C?logo=espressif&logoColor=white)

Platform ini adalah sistem pemantauan telemetri medis *end-to-end* berbasis *Internet of Things* (IoT). Sistem ini memantau tanda-tanda vital pasien, yaitu **Detak Jantung (*Heart Rate* / BPM)** dan **Saturasi Oksigen (*SpO2 %*)**, menggunakan mikrokontroler ESP32 dan sensor optik MAX30102.

Perangkat dirancang dengan sistem **On-Demand Timed Session**: perangkat ESP32 berada dalam mode *standby* dan **baru bekerja mengambil data ketika tombol ditekan di dashboard** setelah admin/operator login. Data diambil selama jangka waktu tertentu (misalnya **30 detik**), kemudian seluruh sampel yang masuk selama rentang waktu tersebut **dirata-ratakan secara otomatis** dan disimpan ke basis data (MariaDB/MySQL).

---

## 📑 Daftar Isi

- [Fitur Utama](#-fitur-utama)
- [Urutan Alur Kerja Sistem](#-urutan-alur-kerja-sistem)
- [Arsitektur Sistem & Alur Data](#-arsitektur-sistem--alur-data)
- [Keamanan Kriptografi (Ascon-AEAD128 & EdDSA Ed25519)](#-keamanan-kriptografi-ascon-aead128--eddsa-ed25519)
- [Topik & Payload MQTT](#-topik--payload-mqtt)
- [Struktur Direktori](#-struktur-direktori)
- [Skema Basis Data](#-skema-basis-data)
- [Panduan Instalasi & Menjalankan](#-panduan-instalasi--menjalankan)
  - [Metode 1: Menggunakan Docker Compose (Direkomendasikan)](#metode-1-menggunakan-docker-compose-direkomendasikan)
  - [Metode 2: Menjalankan Secara Manual (Development Lokal)](#metode-2-menjalankan-secara-manual-development-lokal)
- [Konfigurasi Perangkat Keras & Firmware ESP32](#-konfigurasi-perangkat-keras--firmware-esp32)
  - [Kebutuhan Perangkat](#kebutuhan-perangkat)
  - [Wiring Diagram Pin](#wiring-diagram-pin)
  - [Library Arduino IDE](#library-arduino-ide)
  - [Konfigurasi Firmware](#konfigurasi-firmware)
- [Dokumentasi REST API](#-dokumentasi-rest-api)
- [Pengujian Tanpa Perangkat Fisik (Simulator Bawaan)](#-pengujian-tanpa-perangkat-fisik-simulator-bawaan)
- [Disclaimer & Aspek Keamanan](#-disclaimer--aspek-keamanan)

---

## ✨ Fitur Utama

1. **Autentikasi Login & Manajemen Pengguna (Admin & Operator):**
   - Dilengkapi halaman login aman menggunakan token sesi dan hashing kata sandi (`scrypt`).
   - Akun administrator bawaan (`admin` / `admin123`) dapat mengelola (menambah/menghapus) akun pengguna lain langsung dari modal **Kelola User** yang tersimpan di database MySQL/MariaDB.
2. **Pengambilan Data Berbasis Tombol & Durasi Waktu (misal 30 Detik):**
   - Perangkat ESP32 **tidak mengambil data secara terus-menerus**, melainkan menunggu perintah dari tombol **"Mulai Pengambilan Data"** di dashboard.
   - Durasi pengambilan data dapat dipilih (**15 detik**, **30 detik**, atau **60 detik**) dilengkapi *progress bar* dan *countdown timer* *real-time*.
3. **Perhitungan Rata-Rata Otomatis di Akhir Sesi:**
   - Selama jangka waktu pengambilan data (misal 30 detik), seluruh sampel BPM dan SpO2 yang valid dikumpulkan.
   - Begitu waktu habis, sistem otomatis menghentikan pembacaan sensor, menghitung **rata-rata BPM (`avg_heart_rate`)**, **rata-rata SpO2 (`avg_spo2`)**, nilai minimum/maksimum, jumlah sampel, serta kesimpulan evaluasi klinis, lalu menampilkannya pada **Modal Rangkuman Hasil** dan tabel **Riwayat Rata-Rata Sesi**.
4. **Penyaringan Sinyal Sensor Cerdas (Firmware Level — Sesuai `health_monitor-no-iot.ino`):**
   - **Filter 1 (IR Threshold Filtering):** Ambang batas inframerah (`irValue < 20000`) untuk mendeteksi apakah jari benar-benar menempel pada sensor.
   - **Filter 2 (PBA Algorithm & Rentang Fisiologis):** Mengabaikan noise di luar rentang kewajaran manusia (`40.0 <= BPM <= 180.0`).
   - **Moving Average (`RATE_SIZE = 5`):** Perataan 5 sampel valid terakhir untuk menghasilkan pembacaan BPM yang stabil dan mulus.
   - **Filter 3 (Valid Output Gate):** Hanya menampilkan dan mempublikasikan nilai ketika `beatAvg > 0`.
5. **Visualisasi Interaktif & Ekspor Data:**
   - Grafik tren garis ganda (*dual-axis*) *real-time* berbasis Chart.js.
   - Dua tab riwayat: **Riwayat Rata-Rata Sesi** dan **Telemetri Mentah Real-Time**, dilengkapi fitur **Unduh CSV**.
6. **Dukungan Dual-Database & Simulator Bawaan:**
   - Terintegrasi dengan **MariaDB / MySQL** disertai *automatic fallback* ke penyimpanan file JSON lokal (`dashboard/data/health_records.json`).
   - Sakelar **Simulator ESP32** di dashboard untuk menguji alur 30 detik dan perhitungan rata-rata tanpa perangkat keras fisik.

---

## 🔄 Urutan Alur Kerja Sistem

1. **Login Admin:** Admin/Operator membuka dashboard (`http://localhost:3000`) dan login menggunakan akun terdaftar (default: `admin` / `admin123`).
2. **Klik Tombol Mulai di Dashboard:** Pilih pasien dan durasi (default **30 detik**), lalu klik tombol **"Mulai Pengambilan Data (30s)"**.
3. **Pengiriman Perintah ke Perangkat:** Backend mengirimkan payload JSON otorisasi (`status: "authorized"`, `duration_seconds: 30`) via MQTT ke topik `health/device01/session`.
4. **Akuisisi Data Selama 30 Detik:** ESP32 mulai membaca sensor MAX30102 menggunakan filter bawaan dan mengirimkan paket telemetri ke `health/device01/vitals` selama 30 detik.
5. **Rata-Rata & Selesai Otomatis:** Setelah 30 detik berakhir:
   - ESP32 menghentikan pembacaan sensor dan kembali ke mode *standby*.
   - Backend dan perangkat menghitung **rata-rata BPM & SpO2** dari seluruh data yang masuk selama 30 detik tersebut.
   - Dashboard menampilkan pop-up **Rangkuman Pengambilan Data Selesai** beserta hasil rata-rata dan menyimpannya ke database.

---

## 🏗 Arsitektur Sistem & Alur Data

```mermaid
flowchart LR
    subgraph Edge ["Hardware Layer"]
        ESP32["ESP32 + MAX30102\n(health_monitor.ino)"]
        SIM["Built-in Simulator\n(Web Dashboard)"]
    end

    subgraph Broker ["Message Broker"]
        MQTT["Mosquitto MQTT Broker\n(Port 1883)"]
    end

    subgraph Backend ["Server & Storage"]
        NODE["Node.js / Express Server\n(server.js)"]
        DB[("MariaDB 11\n(healthguard DB)")]
        JSON[("Local JSON Fallback\n(health_records.json)")]
    end

    subgraph Frontend ["Client Presentation"]
        WEB["Web Browser Dashboard\n(Login, Kontrol 30s, Chart.js)"]
    end

    ESP32 -- "1. Subscribe Sesi (Standby)" --> MQTT
    WEB -- "2. Login & Klik Mulai (30s)" --> NODE
    NODE -- "3. Publish Otorisasi + Durasi" --> MQTT
    MQTT -- "4. Trigger Mulai 30s" --> ESP32
    ESP32 -- "5. Publish Vitals Selama 30s" --> MQTT
    SIM -. "Simulasi Vitals" .-> NODE
    MQTT -- "6. Forward Vitals" --> NODE
    NODE -- "7. Hitung Rata-Rata & Simpan" --> DB
    NODE -. "Fallback" .-> JSON
    NODE -- "8. Broadcast Real-Time & Ringkasan" --> WEB
```

---

## 🔐 Keamanan Kriptografi (Ascon-AEAD128 & EdDSA Ed25519)

Seluruh komunikasi MQTT antara **Backend Server** dan **ESP32**, tanda tangan ringkasan sesi klinis pada basis data, serta token autentikasi operator diamankan dengan skema kriptografi hibrida (**Encrypt-then-Sign**):

1. **Ascon-AEAD128 (`NIST SP 800-232`) — Kerahasiaan & Integritas Ringan untuk IoT:**
   - Menggunakan kunci simetris 128-bit (`ASCON_SHARED_KEY`), nonce acak 128-bit (`esp_fill_random` di ESP32 / `crypto.randomBytes` di Node.js), rate 128-bit, dan authentication tag 128-bit.
   - Mengikat metadata protokol sebagai *Associated Data (AD)* (`HG-v1|{topic}|{device_id}|{seq}`) sehingga paket tidak dapat dipindahkan antar-topik maupun antar-perangkat.
   - Implementasi mandiri tanpa dependensi tambahan tersedia pada [ascon.js](file:///home/handy/Documents/dashboard-iot/dashboard/crypto/ascon.js) dan [ascon_aead128.h](file:///home/handy/Documents/dashboard-iot/perangkat/firmware/ascon_aead128.h).
2. **EdDSA / Ed25519 (`RFC 8032`) — Autentikasi Identitas & Non-Repudiation:**
   - **Autentikasi Mutual MQTT:** Setiap amplop terenkripsi Ascon ditandatangani dengan private key Ed25519 pengirim atas transkrip `AD || nonce || ct || tag`. Penerima memverifikasi tanda tangan Ed25519 terlebih dahulu sebelum mendekripsi Ascon-AEAD128.
   - **Anti-Replay Protection:** Memeriksa keunikan nonce dan kenaikan monotonik `seq` untuk menolak paket duplikat/replay.
   - **Integritas Ringkasan Sesi Database:** Setiap sesi selesai ditandatangani Ed25519 oleh server (`signature_ed25519`) dan dapat diverifikasi ulang melalui `GET /api/sessions/:sessionId/verify`.
   - **Token Sesi Operator:** Token Bearer login ditandatangani Ed25519 (terverifikasi asimetris dan mendukung pencabutan saat logout).
   - Implementasi tersedia pada [eddsa.js](file:///home/handy/Documents/dashboard-iot/dashboard/crypto/eddsa.js) (Node.js native `crypto`) dan [ed25519_ref.h](file:///home/handy/Documents/dashboard-iot/perangkat/firmware/ed25519_ref.h) (header mandiri ESP32 tanpa library tambahan).

### Membuat & Menyinkronkan Kunci Kriptografi

Jalankan skrip pembuat kunci untuk menghasilkan konfigurasi `.env` (Backend) sekaligus array C++ untuk firmware ESP32:

```bash
cd dashboard
npm run keygen
```

Salin blok `.env` ke file `.env` di root proyek, dan salin array `ASCON_SHARED_KEY`, `DEVICE_ED25519_SEED`, serta `SERVER_ED25519_PUBKEY` ke `perangkat/firmware/health_monitor.ino`.

### Format Amplop MQTT Terenkripsi & Tertandatangani

```json
{
  "v": 1,
  "alg": "ASCON-AEAD128",
  "sig_alg": "Ed25519",
  "device_id": "device01",
  "seq": 1,
  "nonce": "<base64 16 byte>",
  "ct": "<base64 ciphertext Ascon-AEAD128>",
  "tag": "<base64 16 byte authentication tag>",
  "sig": "<base64 64 byte tanda tangan Ed25519>"
}
```

### Pengujian Otomatis Kriptografi & Interoperabilitas C++ ESP32

```bash
cd dashboard
npm test
```

---

## 📡 Topik & Payload MQTT

| Topik MQTT | Pengirim | Penerima | Fungsi |
| :--- | :--- | :--- | :--- |
| `health/{device_id}/session` | Backend Server | ESP32 | Mengirim perintah mulai pengambilan data beserta durasi (`duration_seconds`) atau berhenti (`stop`) |
| `health/{device_id}/status` | ESP32 / Simulator | Backend Server | Mengirimkan status perangkat (`online`, `ready_for_measurement`, `measuring`, `completed`, `session_stopped`) |
| `health/{device_id}/vitals` | ESP32 / Simulator | Backend Server | Mengirim paket telemetri denyut jantung dan saturasi oksigen selama sesi aktif |

### Contoh Payload:

- **Mulai Sesi Pengambilan Data (`health/device01/session`):**
  ```json
  {
    "status": "authorized",
    "session_id": "session-1730000000000",
    "patient_id": "patient001",
    "duration_seconds": 30
  }
  ```

- **Hentikan Sesi (`health/device01/session`):**
  ```json
  {
    "status": "stop"
  }
  ```

- **Telemetri Vitals (`health/device01/vitals`):**
  ```json
  {
    "device_id": "device01",
    "patient_id": "patient001",
    "session_id": "session-1730000000000",
    "finger_detected": true,
    "heart_rate_bpm": 76,
    "spo2_percent": 98,
    "hr_valid": true,
    "spo2_valid": true,
    "timestamp_ms": 45120
  }
  ```

- **Status Selesai Beserta Rata-Rata Sesi (`health/device01/status`):**
  ```json
  {
    "device_id": "device01",
    "status": "completed",
    "detail": "Timed measurement finished; standby mode",
    "avg_heart_rate": 77,
    "avg_spo2": 98,
    "total_samples": 25
  }
  ```

---

## 📂 Struktur Direktori

```text
dashboard-iot/
├── docker-compose.yml              # Konfigurasi orkestrasi kontainer Docker
├── .env.example                    # Contoh konfigurasi environment variables
├── README.md                       # Dokumentasi utama proyek
├── dashboard/                      # Aplikasi Web Backend & Frontend
│   ├── Dockerfile                  # Image Docker untuk dashboard
│   ├── package.json                # Dependensi Node.js (express, ws, mqtt, mysql2, dotenv)
│   ├── server.js                   # Backend server (Auth, MQTT, WebSocket, Averaging, DB)
│   ├── data/                       # Direktori data fallback JSON
│   └── public/                     # Frontend client aset
│       ├── index.html              # Antarmuka Login, Dashboard, & Modal Ringkasan
│       ├── style.css               # Styling UI (Dark theme & Glassmorphism)
│       └── app.js                  # Logika Auth, Timer 30s, WebSocket, dan Chart.js
├── database/                       # Skrip Basis Data
│   └── init.sql                    # Skema DDL MariaDB/MySQL (patients, sessions, measurements, users)
└── perangkat/                      # Kode Sumber Perangkat Keras / Firmware
    └── firmware/
        ├── health_monitor.ino      # Firmware utama ESP32 (Wi-Fi + MQTT + Sesi Berdurasi + MAX30102)
        └── health_monitor-no-iot.ino # Versi uji coba sensor offline via Serial Monitor
```

---

## 🗄 Skema Basis Data

Sistem menggunakan basis data relasional MariaDB/MySQL dengan **4 tabel utama** (`database/init.sql`):

1. **`users`**: Menyimpan akun pengguna untuk autentikasi dashboard.
   - `id` (PK, INT Auto Increment)
   - `username` (UNIQUE, VARCHAR 64)
   - `password_hash` (VARCHAR 255)
   - `full_name` (VARCHAR 128)
   - `role` (`admin`, `operator`)
   - `created_at` (TIMESTAMP)
2. **`patients`**: Menyimpan master data identitas pasien.
   - `patient_id` (PK, VARCHAR 64)
   - `display_name` (VARCHAR 128)
   - `birth_year` (INT)
   - `created_at` (TIMESTAMP)
3. **`sessions`**: Mencatat riwayat sesi pengambilan data beserta **hasil rata-rata** selama durasi sesi.
   - `session_id` (PK, VARCHAR 64)
   - `patient_id` (FK -> `patients.patient_id`)
   - `device_id` (VARCHAR 64)
   - `duration_seconds` (INT, default `30`)
   - `avg_heart_rate` (INT NULL — Rata-rata BPM selama sesi)
   - `avg_spo2` (INT NULL — Rata-rata SpO2 selama sesi)
   - `min_heart_rate`, `max_heart_rate` (INT NULL)
   - `total_samples` (INT — Total sampel valid yang dirata-ratakan)
   - `diagnosis` (VARCHAR 128 — Evaluasi klinis otomatis)
   - `status` (`authorized`, `completed`, `cancelled`, `expired`)
   - `started_at`, `ended_at` (TIMESTAMP)
4. **`measurements`**: Menyimpan rekaman pembacaan sensor mentah (*raw telemetry*) setiap detik selama sesi.
   - `id` (PK, BIGINT Auto Increment)
   - `session_id` (FK -> `sessions.session_id`)
   - `patient_id`, `device_id` (VARCHAR 64)
   - `heart_rate_bpm`, `spo2_percent` (INT)
   - `finger_detected`, `hr_valid`, `spo2_valid` (TINYINT 1)
   - `measured_at` (TIMESTAMP)

---

## 🚀 Panduan Instalasi & Menjalankan

### Metode 1: Menggunakan Docker Compose (Direkomendasikan)

Pastikan [Docker](https://www.docker.com/) telah terpasang dan berjalan di komputer Anda.

1. **Salin file konfigurasi `.env` (opsional):**
   ```bash
   cp .env.example .env
   ```
2. **Jalankan semua layanan:**
   ```bash
   docker compose up -d --build
   ```
3. **Periksa status kontainer:**
   ```bash
   docker compose ps
   ```
4. **Buka Dashboard di Peramban:**
   Akses `http://localhost:3000` dan login menggunakan:
   - **Username:** `admin`
   - **Password:** `admin123`

Layanan yang otomatis berjalan:
- **Broker MQTT (Mosquitto):** `localhost:1883`
- **Database (MariaDB):** `localhost:3306`
- **Web Dashboard:** `http://localhost:3000`

---

### Metode 2: Menjalankan Secara Manual (Development Lokal)

Jika Anda ingin menjalankan backend secara langsung menggunakan Node.js tanpa Docker:

1. **Masuk ke folder `dashboard` dan pasang modul:**
   ```bash
   cd dashboard
   npm install
   ```
2. **Jalankan Server Dashboard:**
   ```bash
   npm start
   ```
3. **Buka Peramban:**
   Akses `http://localhost:3000` dan login dengan `admin` / `admin123`.

### Konfigurasi Variabel Lingkungan (`.env`)

Anda dapat menyesuaikan konfigurasi melalui file `.env` di root proyek (lihat [.env.example](file:///home/handy/Documents/dashboard-iot/.env.example)):

| Variabel | Default | Keterangan |
| :--- | :--- | :--- |
| `PORT` | `3000` | Port HTTP & WebSocket dashboard |
| `MQTT_BROKER_URL` | `mqtt://localhost:1883` | Alamat broker MQTT Mosquitto |
| `MQTT_USER` | *(kosong)* | Username broker MQTT |
| `MQTT_PASS` | *(kosong)* | Password broker MQTT |
| `DEFAULT_DEVICE_ID` | `device01` | Device ID target ESP32 |
| `DB_HOST` | *(kosong / lokal)* | Host database MySQL/MariaDB (kosong = fallback JSON lokal) |
| `DB_PORT` | `3306` | Port database MySQL/MariaDB |
| `DB_USER` | `healthuser` | User database |
| `DB_PASSWORD` | *(kosong)* | Password database |
| `DB_NAME` | `healthguard` | Nama database |
| `ADMIN_USER` | `admin` | Username akun administrator bawaan |
| `ADMIN_PASSWORD` | `admin123` | Kata sandi akun administrator bawaan |
| `ADMIN_FULLNAME` | `Administrator HealthGuard` | Nama lengkap administrator bawaan |

---

## 🔌 Konfigurasi Perangkat Keras & Firmware ESP32

### Kebutuhan Perangkat

1. **ESP32 NodeMCU / DevKit V1** (30 atau 38 pin)
2. **Modul Sensor MAX30102** (Pulse Oximeter & Heart-Rate Sensor)
3. **Kabel Jumper** (Female to Female)
4. Kabel Micro-USB / Type-C untuk pemrograman dan catu daya

### Wiring Diagram Pin

Hubungkan modul MAX30102 ke pin I2C default ESP32:

| Pin Sensor MAX30102 | Pin ESP32 | Keterangan |
| :--- | :--- | :--- |
| **VIN / VCC** | **3V3** (atau 5V sesuai modul breakout) | Catu Daya Sensor |
| **GND** | **GND** | Ground bersama |
| **SDA** | **GPIO 21** | I2C Data Line |
| **SCL** | **GPIO 22** | I2C Clock Line |

### Library Arduino IDE

Buka Arduino IDE (*Library Manager* / `Ctrl + Shift + I`), lalu pasang library berikut:
1. **PubSubClient** oleh Nick O'Leary (Koneksi MQTT)
2. **ArduinoJson** oleh Benoît Blanchon (Parsing JSON payload)
3. **SparkFun MAX3010x Pulse and Proximity Sensor Library** oleh SparkFun Electronics

### Konfigurasi Firmware

Buka file `perangkat/firmware/health_monitor.ino`, kemudian sesuaikan konstanta jaringan:

```cpp
// Konfigurasi Wi-Fi & MQTT
const char* WIFI_SSID = "NAMA_WIFI_ANDA";
const char* WIFI_PASS = "PASSWORD_WIFI_ANDA";

const char* MQTT_HOST = "192.168.1.100"; // IP server broker MQTT
const uint16_t MQTT_PORT = 1883;
const char* MQTT_USER = "MQTT_USER";
const char* MQTT_PASS = "MQTT_PASSWORD";
const char* DEVICE_ID = "device01";
```

Unggah (*flash*) sketsa ke ESP32 melalui Arduino IDE dan buka *Serial Monitor* pada *baud rate* `115200`. Perangkat akan menunggu perintah tombol mulai dari dashboard sebelum membaca sensor.

---

## 🛠 Dokumentasi REST API

| Method | Endpoint | Akses | Deskripsi |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/auth/login` | Publik | Login pengguna dan mendapatkan Bearer token sesi |
| `GET` | `/api/auth/me` | Auth | Memeriksa profil sesi pengguna yang sedang login |
| `POST` | `/api/auth/logout` | Auth | Mengakhiri sesi login pengguna |
| `GET` | `/api/admin/users` | Admin | Mengambil daftar seluruh pengguna terdaftar di database |
| `POST` | `/api/admin/users` | Admin | Membuat akun pengguna baru (`admin` / `operator`) |
| `DELETE` | `/api/admin/users/:id` | Admin | Menghapus akun pengguna berdasarkan ID |
| `GET` | `/api/patients` | Publik/Auth | Mengambil daftar pasien terdaftar |
| `GET` | `/api/sessions/active` | Publik/Auth | Mengecek sesi pengambilan data yang sedang aktif |
| `POST` | `/api/sessions/start` | Auth | Memulai sesi pengambilan data berdurasi (misal 30 detik) & mengirim perintah ke ESP32 |
| `POST` | `/api/sessions/stop` | Auth | Menghentikan sesi lebih awal dan langsung menghitung rata-rata data yang sudah masuk |
| `GET` | `/api/sessions/history` | Publik/Auth | Mengambil riwayat hasil rata-rata setiap sesi pengukuran |
| `GET` | `/api/measurements?limit=50` | Publik/Auth | Mengambil riwayat sampel pengukuran mentah terbaru |
| `POST` | `/api/simulator/toggle` | Auth | Mengaktifkan atau mematikan simulator perangkat ESP32 (terenkripsi Ascon + Ed25519) |
| `GET` | `/api/crypto/status` | Auth | Menampilkan status algoritma Ascon-AEAD128 & Ed25519, public key server, dan statistik paket terverifikasi/ditolak |
| `GET` | `/api/sessions/:sessionId/verify` | Auth | Memverifikasi tanda tangan digital Ed25519 atas ringkasan sesi tersimpan di database |

---

## 🧪 Pengujian Tanpa Perangkat Fisik (Simulator Bawaan)

Jika Anda belum menghubungkan ESP32 fisik, Anda dapat menguji seluruh alur menggunakan simulator bawaan:

1. Buka `http://localhost:3000` dan login sebagai **Admin** (`admin` / `admin123`).
2. Aktifkan sakelar **"Simulator ESP32"** di pojok kanan atas header.
3. Pilih pasien (misal: *Pasien Demo 001*) dan pilih durasi pengambilan data (misal: **30 Detik**).
4. Klik tombol **"Mulai Pengambilan Data (30s)"**.
5. Selama 30 detik, *progress bar* akan berjalan dan grafik menampilkan pembacaan BPM & SpO2 secara *real-time*.
6. Setelah 30 detik selesai, modal **Rangkuman Pengambilan Data Selesai** otomatis muncul menampilkan **Rata-Rata Denyut Nadi (BPM)** dan **Rata-Rata Saturasi Oksigen (SpO2)** selama sesi tersebut, serta menyimpannya ke tabel **Riwayat Rata-Rata Sesi**.

---

## ⚠️ Disclaimer & Aspek Keamanan

- **Bukan Perangkat Diagnostik Medis:** Pembacaan sensor MAX30102 pada sistem ini dibuat untuk tujuan purwarupa, edukasi, dan penelitian IoT. Hasil pengukuran tidak boleh digunakan sebagai pengganti diagnosis medis resmi oleh tenaga kesehatan profesional.
- **Privasi & Keamanan:** Salin `.env.example` menjadi `.env` dan ubah kata sandi default sebelum digunakan pada lingkungan produksi.
