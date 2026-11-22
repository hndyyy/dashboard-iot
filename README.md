# 🩺 HealthGuard IoT — Sistem Pemantauan Telemetri BPM & SpO2

![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-v22-339933?logo=node.js&logoColor=white)
![Express](https://img.shields.io/badge/Express-5.x-000000?logo=express&logoColor=white)
![MQTT](https://img.shields.io/badge/MQTT-Mosquitto%20v2-660066?logo=eclipse-mosquitto&logoColor=white)
![MariaDB](https://img.shields.io/badge/Database-MariaDB%2011-003545?logo=mariadb&logoColor=white)
![ESP32](https://img.shields.io/badge/Hardware-ESP32%20Dual--Core%20%2B%20MAX30102-E7352C?logo=espressif&logoColor=white)
![Crypto](https://img.shields.io/badge/Security-Ascon--AEAD128%20%2B%20Ed25519-2B7A85)

**HealthGuard IoT** adalah platform pemantauan telemetri tanda vital *end-to-end* berbasis *Internet of Things* (IoT) untuk mengukur **Denyut Jantung (*Heart Rate* / BPM)** dan **Saturasi Oksigen (*SpO2 %*)** menggunakan mikrokontroler **ESP32** dan sensor optik **MAX30102**.

Platform ini menggabungkan empat pilar utama:
1. **On-Demand Timed Session:** ESP32 berada dalam mode *standby* dan hanya melakukan akuisisi data saat operator/admin menekan tombol mulai di dashboard dengan durasi terukur (15, 30, atau 60 detik), lalu sistem menghitung rata-rata serta evaluasi klinis secara otomatis.
2. **Pemrosesan Sinyal Real-Time Dual-Core FreeRTOS pada ESP32:** Pembacaan FIFO 50 Hz, deteksi puncak PPG adaptif (*scale-independent*), interpolasi puncak parabolik, penolakan *outlier*, *trimmed median* + EMA, dan perhitungan SpO2 asli dari rasio AC/DC LED Red & IR dijalankan di **Core 0**, terpisah penuh dari jaringan MQTT dan kriptografi di **Core 1**.
3. **Keamanan Kriptografi Hibrida (*Encrypt-then-Sign*):** Seluruh paket MQTT diamankan dengan **Ascon-AEAD128 (NIST SP 800-232)** dan **EdDSA Ed25519 (RFC 8032)** lengkap dengan proteksi *anti-replay*, penandatanganan ringkasan sesi di basis data, serta token autentikasi operator bertanda tangan Ed25519.
4. **Clinical Admin Workspace & Manajemen Pasien KTP:** Antarmuka admin modular non-bento dengan *sidebar* lipat, *breadcrumb* dinamis, tema gelap/terang terverifikasi WCAG AA, grafik Canvas 2D *real-time* tanpa dependensi eksternal, CRUD identitas pasien lengkap sesuai KTP, dan riwayat pemeriksaan *master-detail* khusus per pasien beserta ekspor CSV.

---

## 📑 Daftar Isi

- [Fitur Utama](#-fitur-utama)
- [Urutan Alur Kerja Sistem](#-urutan-alur-kerja-sistem)
- [Arsitektur Sistem & Alur Data](#-arsitektur-sistem--alur-data)
- [Keamanan Kriptografi (Ascon-AEAD128 & EdDSA Ed25519)](#-keamanan-kriptografi-ascon-aead128--eddsa-ed25519)
  - [Empat Lapisan Proteksi](#empat-lapisan-proteksi)
  - [Skema Amplop MQTT Encrypt-then-Sign](#skema-amplop-mqtt-encrypt-then-sign)
  - [Membuat & Menyinkronkan Kunci Kriptografi](#membuat--menyinkronkan-kunci-kriptografi)
  - [Pengujian Otomatis Kriptografi & Interoperabilitas C++](#pengujian-otomatis-kriptografi--interoperabilitas-c)
- [Pemrosesan Sinyal & Arsitektur Firmware ESP32](#-pemrosesan-sinyal--arsitektur-firmware-esp32)
  - [Pemisahan Tugas Dual-Core FreeRTOS](#pemisahan-tugas-dual-core-freertos)
  - [Pipeline DSP Deteksi BPM Adaptif (50 Hz)](#pipeline-dsp-deteksi-bpm-adaptif-50-hz)
  - [Pipeline Perhitungan SpO2 Asli (Red/IR AC-DC)](#pipeline-perhitungan-spo2-asli-redir-ac-dc)
  - [Perbandingan Firmware Produksi vs Uji Offline](#perbandingan-firmware-produksi-vs-uji-offline)
- [Antarmuka Web Dashboard (Clinical Admin Workspace)](#-antarmuka-web-dashboard-clinical-admin-workspace)
  - [Peta Layar & Navigasi](#peta-layar--navigasi)
  - [Grafik Telemetri Canvas 2D & Evaluasi Klinis Otomatis](#grafik-telemetri-canvas-2d--evaluasi-klinis-otomatis)
- [Topik, Status & Payload MQTT](#-topik-status--payload-mqtt)
- [Struktur Direktori](#-struktur-direktori)
- [Skema Basis Data](#-skema-basis-data)
- [Panduan Instalasi & Menjalankan](#-panduan-instalasi--menjalankan)
  - [Metode 1: Menggunakan Docker Compose (Direkomendasikan)](#metode-1-menggunakan-docker-compose-direkomendasikan)
  - [Metode 2: Menjalankan Secara Manual (Development Lokal)](#metode-2-menjalankan-secara-manual-development-lokal)
  - [Konfigurasi Variabel Lingkungan (.env)](#konfigurasi-variabel-lingkungan-env)
- [Konfigurasi Perangkat Keras & Firmware ESP32](#-konfigurasi-perangkat-keras--firmware-esp32)
  - [Kebutuhan Perangkat](#kebutuhan-perangkat)
  - [Wiring Diagram Pin](#wiring-diagram-pin)
  - [Library Arduino IDE](#library-arduino-ide)
  - [Konfigurasi & Flashing Firmware](#konfigurasi--flashing-firmware)
- [Dokumentasi REST API & WebSocket](#-dokumentasi-rest-api--websocket)
  - [REST API Endpoints](#rest-api-endpoints)
  - [Event WebSocket Real-Time (/ws)](#event-websocket-real-time-ws)
- [Pengujian Tanpa Perangkat Fisik (Simulator Bawaan)](#-pengujian-tanpa-perangkat-fisik-simulator-bawaan)
- [Pemecahan Masalah (Troubleshooting)](#-pemecahan-masalah-troubleshooting)
- [Disclaimer & Aspek Keamanan](#-disclaimer--aspek-keamanan)

---

## ✨ Fitur Utama

1. **Autentikasi RBAC & Manajemen Pengguna (`admin` / `operator`):**
   - Halaman login aman dengan hashing kata sandi `scrypt` (salt acak 16-byte + `crypto.timingSafeEqual`) dan token sesi Bearer *stateless* yang ditandatangani **Ed25519** (berlaku 24 jam, mendukung revokasi saat logout).
   - Akun administrator bawaan (`admin` / `admin123` atau sesuai `.env`) dapat menambah dan menghapus akun operator/admin lain dari halaman **Pengguna** (dilengkapi konfirmasi dua langkah dan proteksi hapus akun sendiri).
2. **Antarmuka *Clinical Admin Workspace* (WCAG AA, Dark & Light Mode):**
   - Tata letak ruang kerja klinis non-bento mengacu pada [design.md](design.md): *sidebar* kiri yang dapat dilipat (*drawer* di `< 1024px`), *top bar* dengan *breadcrumb* dinamis, dan menu pengaturan akun di pojok kanan atas.
   - Tipografi `Miranda Sans` dengan angka `tabular-nums`, dukungan **Mode Gelap** (default) dan **Mode Terang** tersimpan di `localStorage`, dialog HTML native (`<dialog>`), navigasi keyboard penuh (`Escape`, `ArrowLeft`/`ArrowRight`), serta kepatuhan `prefers-reduced-motion`.
3. **Pengambilan Data *On-Demand Timed Session* & Evaluasi Klinis Otomatis:**
   - Pilihan durasi sesi di UI (**15 detik**, **30 detik**, **60 detik**; rentang API **5–300 detik**) dengan *countdown timer* dan *progress bar* *real-time*.
   - Di akhir sesi (atau saat dihentikan manual lebih awal), backend menghitung **rata-rata BPM (`avg_heart_rate`)**, **Min/Maks BPM**, **rata-rata SpO2 (`avg_spo2`)**, jumlah sampel valid, dan kesimpulan evaluasi klinis otomatis, menandatanganinya dengan Ed25519, lalu menampilkannya pada modal **Rangkuman Sesi Pengukuran** serta panel **Hasil Sesi Terakhir**.
4. **Manajemen Pasien Lengkap (Format KTP) & Riwayat *Master-Detail* per Pasien:**
   - CRUD penuh data pasien (`POST`, `PUT`, `DELETE`) dengan 14 atribut identitas & domisili (NIK, nama lengkap, ID pasien opsional/otomatis, tempat & tanggal lahir, jenis kelamin, golongan darah, agama, status perkawinan, pekerjaan, telepon, alamat jalan/RT/RW, kelurahan/kecamatan, kota/provinsi).
   - Mendukung **Quick Add Pasien** langsung dari dropdown pemilih pasien di halaman Pemantauan tanpa berpindah halaman.
   - Halaman **Riwayat Pemeriksaan** memisahkan data secara ketat per pasien (*master-detail* dengan pencarian pasien), memiliki dua tab (**Riwayat Sesi** dan **Log Telemetri Mentah**), pembaruan baris *live* via WebSocket, dan fitur **Unduh CSV** per pasien.
5. **Pemrosesan Sinyal Sensor Dual-Core & SpO2 Asli di Firmware ESP32:**
   - Pembacaan FIFO MAX30102 pada **50 Hz efektif** berjalan di **Core 0** secara paralel, sehingga tidak pernah terganggu oleh proses enkripsi Ascon-AEAD128, penandatanganan Ed25519, maupun transmisi MQTT di **Core 1**.
   - Algoritma PPG adaptif *scale-independent* menggantikan `heartRate.h` (bebas batas amplitudo AC < 1000), dilengkapi interpolasi puncak parabolik, *refractory period* anti-*dicrotic notch*, penolakan *outlier* 3-detak, *trimmed median* 10 detak + EMA, serta kalkulasi SpO2 asli berbasis rasio AC/DC Red & IR dengan *linear detrending* dan cek korelasi fase (*anti-motion artifact*).
6. **Keamanan Kriptografi Hibrida *End-to-End* Transparan:**
   - Semua paket MQTT menggunakan skema **Encrypt-then-Sign** (`Ascon-AEAD128` + `Ed25519`) dengan *Associated Data* terikat topik/perangkat/urutan serta proteksi *anti-replay*.
   - Bekerja diam-diam di latar belakang tanpa membebani tampilan operator klinis, disertai endpoint audit `/api/crypto/status` dan `/api/sessions/:sessionId/verify`.
7. **Dual-Storage Berdaya Tahan Tinggi & Simulator Terenkripsi:**
   - Terintegrasi dengan **MariaDB 11 / MySQL** (pool 10 koneksi, *auto-retry* 20 kali saat startup, *auto-migration* kolom) disertai *automatic fallback* ke file JSON lokal (`dashboard/data/health_records.json`).
   - **Simulator ESP32** bawaan di menu akun pojok kanan atas menjalankan *pipeline* enkripsi Ascon-AEAD128 + tanda tangan Ed25519 secara penuh untuk pengujian tanpa perangkat keras fisik.

---

## 🔄 Urutan Alur Kerja Sistem

1. **Autentikasi Operator/Admin:** Pengguna membuka `http://localhost:3000` dan login (`POST /api/auth/login`). Backend memverifikasi hash `scrypt` dan menerbitkan token Bearer bertanda tangan Ed25519.
2. **Pemilihan / Pendaftaran Pasien:** Operator memilih pasien terdaftar di halaman **Pemantauan** (atau menambah pasien baru secara instan lewat opsi `+ Tambah pasien baru...` / halaman **Daftar Pasien**), menentukan durasi sesi (default **30 detik**) dan `device_id` target (`device01`).
3. **Otorisasi Sesi Terenkripsi:** Klik **Mulai sesi (30s)** memanggil `POST /api/sessions/start`. Backend mencatat sesi berstatus `authorized`, menyalakan timer sesi, dan mempublikasikan perintah sesi yang telah dienkripsi **Ascon-AEAD128** dan ditandatangani **Ed25519** ke topik `health/device01/session` (QoS 1).
4. **Verifikasi & Akuisisi Dual-Core di ESP32:**
   - **Core 1** menerima amplop MQTT, memverifikasi tanda tangan Ed25519 Server -> memeriksa urutan `seq` (*anti-replay*) -> mendekripsi dan memverifikasi tag Ascon-AEAD128 -> mengaktifkan flag pengukuran dan mereset filter secara atomik.
   - **Core 0** (`sensorTask`) menguras FIFO MAX30102 @ 50 Hz, menjalankan deteksi puncak PPG adaptif & perhitungan SpO2 Red/IR secara kontinu, lalu menerbitkan `VitalsSnapshot` lintas-core.
   - Setiap 1 detik, **Core 1** membungkus telemetri dengan Ascon-AEAD128 (nonce 128-bit dari hardware TRNG `esp_fill_random`) + tanda tangan Ed25519 perangkat dan mempublikasikannya ke `health/device01/vitals`.
5. **Validasi, Penyimpanan & Visualisasi Real-Time:** Backend memverifikasi amplop paket masuk (Ed25519 -> *nonce cache* -> dekripsi Ascon -> *monotonic seq* -> validasi `session_id` aktif), menyimpan sampel valid ke MariaDB/JSON, dan menyiarkannya via WebSocket `/ws` ke grafik Canvas 2D dan panel pembacaan langsung.
6. **Finalisasi, Diagnosis & Non-Repudiation:** Saat durasi berakhir (atau tombol **Hentikan** ditekan):
   - ESP32 menghentikan pembacaan sensor, melaporkan status `completed` beserta rata-rata sisi perangkat, dan kembali ke mode *standby*.
   - Backend menghitung rata-rata BPM, Min/Maks BPM, rata-rata SpO2, total sampel, serta evaluasi klinis otomatis; menandatangani ringkasan sesi dengan private key Ed25519 server (`signature_ed25519`); menyimpan ke database; dan mengirim perintah `stop` terenkripsi ke ESP32.
   - Dashboard membuka modal **Rangkuman Sesi Pengukuran** dan memperbarui riwayat pada halaman **Riwayat Pemeriksaan** milik pasien terkait.

---

## 🏗 Arsitektur Sistem & Alur Data

### Diagram Arsitektur Komponen

```mermaid
flowchart LR
    subgraph Edge ["Hardware & Edge Layer"]
        C0["ESP32 Core 0\n(sensorTask: MAX30102 FIFO 50Hz\nPPG Beat & Real SpO2 DSP)"]
        C1["ESP32 Core 1\n(loopTask 24KB: Wi-Fi, MQTT,\nAscon-AEAD128 + Ed25519)"]
        SIM["Built-in Simulator\n(Backend Node.js,\nAscon + Ed25519)"]
        C0 <-->|"portMUX VitalsSnapshot"| C1
    end

    subgraph Broker ["Message Broker"]
        MQTT["Mosquitto MQTT Broker v2\n(Port 1883)"]
    end

    subgraph Backend ["Server & Persistence Layer"]
        NODE["Node.js v22 / Express 5\n(server.js + WebSocket /ws)"]
        CRYPTO["Hybrid Crypto Manager\n(Ascon-AEAD128 + Ed25519\nAnti-Replay & Token Signing)"]
        DB[("MariaDB 11\n(healthguard DB)")]
        JSON[("Local JSON Fallback\n(health_records.json)")]
        NODE <--> CRYPTO
    end

    subgraph Frontend ["Clinical Admin Workspace"]
        WEB["Browser SPA (Dark/Light WCAG AA)\nPemantauan | Riwayat per Pasien\nDaftar Pasien KTP | Pengguna"]
    end

    WEB -- "REST API (Bearer Ed25519)" --> NODE
    NODE -- "WebSocket /ws (Real-Time)" --> WEB
    NODE -- "Publish /session (QoS 1)\nAscon + Server Ed25519" --> MQTT
    MQTT -- "Deliver /session" --> C1
    C1 -- "Publish /vitals & /status\nAscon + Device Ed25519" --> MQTT
    MQTT -- "Forward /vitals & /status" --> NODE
    SIM -. "Internal Encrypted Loop" .-> NODE
    NODE -- "Read/Write + Auto-Migrate" --> DB
    NODE -. "Automatic Fallback" .-> JSON
```

### Diagram Urutan Sesi Terenkripsi (*Encrypt-then-Sign*)

```mermaid
sequenceDiagram
    actor Op as Operator / Admin
    participant UI as Web Dashboard
    participant API as Backend Server (Node.js)
    participant MQ as Mosquitto MQTT
    participant ESP as ESP32 (Core 1 & Core 0)
    participant DB as MariaDB / JSON

    Op->>UI: Login & pilih pasien + durasi (30s) -> Klik "Mulai sesi"
    UI->>API: POST /api/sessions/start (Bearer Token Ed25519)
    API->>DB: INSERT sessions (status = authorized)
    API->>API: Wrap perintah: Ascon-AEAD128.encrypt + Ed25519.sign(Server SK)
    API->>MQ: Publish health/device01/session (QoS 1)
    MQ->>ESP: Forward amplop perintah
    ESP->>ESP: Verifikasi Ed25519(Server PK) -> Cek seq -> Dekripsi Ascon
    ESP->>MQ: Publish /status (ready_for_measurement, Ascon + Device Ed25519)
    loop Selama 30 Detik (Core 0: 50Hz FIFO | Core 1: Publish 1Hz)
        ESP->>ESP: Core 0 hitung BPM & SpO2 -> snapshot ke Core 1
        ESP->>ESP: Core 1 TRNG nonce -> Ascon.encrypt + Ed25519.sign(Device SK)
        ESP->>MQ: Publish health/device01/vitals
        MQ->>API: Forward amplop vitals
        API->>API: Verifikasi Ed25519(Device PK) -> Cek Nonce -> Dekripsi Ascon -> Cek seq
        API->>DB: INSERT measurements (crypto_verified = 1, packet_seq)
        API-->>UI: WebSocket broadcast "vitals"
    end
    ESP->>MQ: Publish /status (completed + avg)
    API->>API: Hitung Avg/Min/Max & Diagnosis -> Sign summary (Server Ed25519)
    API->>DB: UPDATE sessions (status = completed, signature_ed25519)
    API->>MQ: Publish /session ("stop", Ascon + Server Ed25519)
    API-->>UI: WebSocket broadcast "session_completed"
    UI-->>Op: Tampilkan Modal Rangkuman Sesi
```

---

## 🔐 Keamanan Kriptografi (Ascon-AEAD128 & EdDSA Ed25519)

Seluruh jalur komunikasi IoT dan data ringkasan sesi dilindungi dengan suite protokol **`ASCON-AEAD128+Ed25519`** (versi protokol `HG-v1`). Implementasi sisi server ([dashboard/crypto/secureEnvelope.js](dashboard/crypto/secureEnvelope.js)) dan firmware C++ ESP32 ([perangkat/firmware/crypto_envelope.h](perangkat/firmware/crypto_envelope.h)) dibangun mandiri tanpa dependensi library pihak ketiga dan diuji kompatibilitas *bit-for-bit*.

### Empat Lapisan Proteksi

| Lapisan | Algoritma & Standar | Peran & Implementasi |
| :--- | :--- | :--- |
| **1. Kerahasiaan & Integritas MQTT** | **Ascon-AEAD128** (`NIST SP 800-232`) | Kunci simetris 128-bit (`ASCON_SHARED_KEY`), nonce 128-bit acak (`esp_fill_random` HW TRNG di ESP32 / `crypto.randomBytes` di Node.js), rate 128-bit, tag autentikasi 128-bit, state 320-bit (`Ascon-p[12]` init/final, `Ascon-p[8]` AD/PT), little-endian, IV `0x00001000808c0001`. Verifikasi tag *constant-time* dengan pembersihan buffer plaintext bila tag gagal. Modul: [ascon.js](dashboard/crypto/ascon.js) (termasuk `Ascon-Hash256`) & [ascon_aead128.h](perangkat/firmware/ascon_aead128.h). |
| **2. Autentikasi Mutual MQTT** | **EdDSA / Ed25519** (`RFC 8032 PureEdDSA`) | Seed 256-bit (32 byte), public key 256-bit (32 byte), tanda tangan 512-bit (64 byte). Sisi server memakai native Node.js OpenSSL ([eddsa.js](dashboard/crypto/eddsa.js)); sisi ESP32 memakai implementasi header-only berbasis TweetNaCl + streaming SHA-512 hemat RAM lengkap dengan penolakan `S >= L` non-kanonik per RFC 8032 §5.1.7 ([ed25519_ref.h](perangkat/firmware/ed25519_ref.h)). |
| **3. Integritas Ringkasan Sesi DB** | **Ed25519 Canonical Signing** | Saat sesi selesai, server menyusun JSON kanonik dari `session_id`, `patient_id`, `device_id`, durasi, rata-rata/min/maks BPM, rata-rata SpO2, total sampel, diagnosis, status, `started_at`, dan `ended_at`, lalu menandatanganinya ke kolom `signature_ed25519`. Dapat diaudit ulang via `GET /api/sessions/:sessionId/verify`. |
| **4. Autentikasi & Sesi Operator** | **scrypt + Ed25519 Stateless Token** | Kata sandi di-hash dengan `scrypt` (salt acak 16-byte, output 64-byte). Login menerbitkan Bearer token berformat `base64url(payload).base64url(sig_ed25519)` yang berlaku 24 jam dan masuk daftar revokasi saat logout. |

### Skema Amplop MQTT *Encrypt-then-Sign*

Setiap paket pada topik `health/{device_id}/session`, `health/{device_id}/vitals`, dan `health/{device_id}/status` dibungkus dengan skema **Encrypt-then-Sign**:

```text
AD         = "HG-v1|" + topic + "|" + device_id + "|" + seq
{ct, tag}  = Ascon-AEAD128.encrypt(ASCON_SHARED_KEY, nonce, plaintextJSON, AD)
transcript = AD || nonce || ct || tag
sig        = Ed25519.sign(senderPrivateKey, transcript)
```

**Format JSON Amplop yang dikirim melalui Mosquitto:**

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

**Urutan Verifikasi Penerima & Proteksi Serangan:**
1. **Validasi Metadata & Binding Topik:** Memastikan versi (`v = 1`), algoritma, panjang `nonce`/`tag`/`sig`, serta mencocokkan `device_id` di topik (`health/{device_id}/...`) dengan `device_id` di dalam amplop.
2. **Verifikasi Tanda Tangan Ed25519 Terlebih Dahulu:** Tanda tangan atas `transcript` diverifikasi sebelum dekripsi untuk mencegah serangan *chosen-ciphertext* dan *decryption oracle*.
3. **Anti-Replay Cache Nonce:** Server menyimpan cache FIFO hingga **2048 nonce** terakhir (`MAX_NONCE_CACHE = 2048`) untuk menolak paket duplikat.
4. **Dekripsi & Verifikasi Tag Ascon-AEAD128:** Mendekripsi `ct` sekaligus mengikat `AD` sehingga paket tidak bisa dipindahkan antar-topik maupun antar-perangkat.
5. **Validasi Nomor Urut Monoton (`seq`):** Menolak paket dengan `seq <= lastSeq`. Khusus saat perangkat ESP32 melakukan *boot*/*reconnect*, server mengizinkan reset `seq = 1` secara aman hanya jika payload status terautentikasi bernilai `online` pada topik `/status`.
6. **Penegakan Kriptografi (`CRYPTO_ENFORCE=true`):** Paket plaintext atau tanpa tanda tangan otomatis ditolak oleh server maupun ESP32 (ESP32 membalas status `security_error`).

### Membuat & Menyinkronkan Kunci Kriptografi

Jalankan skrip [dashboard/scripts/keygen.js](dashboard/scripts/keygen.js) untuk membuat kunci simetris Ascon dan pasangan kunci Ed25519 sekaligus menghasilkan potongan konfigurasi `.env` dan array C++ untuk ESP32:

```bash
cd dashboard
npm run keygen
```

- Salin blok **1** ke file `.env` di root proyek (`ASCON_SHARED_KEY`, `SERVER_ED25519_SEED`, `DEVICE_ED25519_PUBLIC_KEY`, `SIMULATOR_ED25519_SEED`).
- Salin blok **2** (array `ASCON_SHARED_KEY[16]`, `DEVICE_ED25519_SEED[32]`, dan `SERVER_ED25519_PUBKEY[32]`) ke [perangkat/firmware/health_monitor.ino](perangkat/firmware/health_monitor.ino).
- **Mode Pengembangan Otomatis:** Jika variabel kunci di `.env` dibiarkan kosong, backend otomatis membuat kunci baru dan menyimpannya ke `dashboard/data/crypto_keys.json` (hak akses `0600`).
- **Dukungan Multi-Perangkat ESP32:** Untuk mendaftarkan lebih dari satu ESP32, isi variabel `DEVICE_PUBLIC_KEYS_JSON` di `.env`, contoh:
  ```env
  DEVICE_PUBLIC_KEYS_JSON={"device01":"<64-hex-pubkey>","device02":"<64-hex-pubkey>"}
  ```

### Pengujian Otomatis Kriptografi & Interoperabilitas C++

Proyek menyertakan *test suite* lengkap di [dashboard/test/crypto.test.js](dashboard/test/crypto.test.js) yang memverifikasi:
1. **Ascon-AEAD128 & Ascon-Hash256:** *Round-trip* lintas panjang payload (0..127 byte) & AD (0..25 byte) serta penolakan manipulasi 1-bit pada ciphertext, tag, AD, kunci, dan nonce.
2. **Vektor Uji Resmi RFC 8032 §7.1 (Ed25519):** Pencocokan *bit-for-bit* untuk TEST 1 (pesan kosong), TEST 2 (1-byte `0x72`), dan TEST 3 (2-byte `0xaf82`).
3. **Hybrid SecureEnvelope:** Uji *wrap/unwrap*, penolakan *replay*, substitusi topik, manipulasi ciphertext sebelum dekripsi, reset *boot* `seq=1`, tanda tangan ringkasan sesi database, serta token autentikasi operator (verifikasi, tamper, kedaluwarsa).
4. **Interoperabilitas C++ ESP32 <-> Node.js:** Mengompilasi header firmware asli (`ascon_aead128.h`, `ed25519_ref.h`, `crypto_envelope.h`) menggunakan `g++` secara langsung untuk memverifikasi vektor RFC 8032 di C++, mendekripsi amplop perintah Node.js di C++, dan mendekripsi amplop telemetri C++ di Node.js.

```bash
cd dashboard
npm test
```

> **Catatan:** Tahap uji ke-4 (interoperabilitas C++) membutuhkan kompiler `g++` (GCC/MinGW-w64) tersedia di `PATH` sistem.

---

## ⚙️ Pemrosesan Sinyal & Arsitektur Firmware ESP32

Firmware utama [perangkat/firmware/health_monitor.ino](perangkat/firmware/health_monitor.ino) dirancang ulang menggunakan **FreeRTOS Dual-Core** dan algoritma DSP *Photoplethysmography* (PPG) mandiri agar pembacaan detak jantung dan SpO2 tetap akurat, stabil, dan tidak pernah mengalami *dropped sample* saat operasi kriptografi berat berlangsung.

### Pemisahan Tugas Dual-Core FreeRTOS

| Komponen | Core ESP32 | Stack & Timing | Tanggung Jawab |
| :--- | :---: | :--- | :--- |
| **`sensorTask`** | **Core 0** | Stack `4 KB`, Prioritas `2`, Polling `5 ms` | Menguras seluruh sampel baru dari hardware FIFO MAX30102 (50 Hz / 20 ms per sampel) dengan rekonstruksi timestamp mundur (`nowMs - (rem - 1) * 20 ms`), menjalankan seluruh filter PPG & SpO2, lalu menerbitkan `VitalsSnapshot` secara atomik via `portMUX_TYPE sensorMux`. |
| **`loopTask`** | **Core 1** | Stack diperbesar ke **`24 KB`** (`SET_LOOP_TASK_STACK_SIZE(24576)`), Loop `5 ms` | Menjaga koneksi Wi-Fi & MQTT (`PubSubClient` buffer **`2048 byte`**), menjalankan kriptografi Ascon-AEAD128 + Ed25519, mengelola durasi sesi, sinkronisasi reset filter lintas-core (`sensorResetNonce`), log Serial 1 Hz, dan publikasi `/vitals` setiap `1000 ms`. |

### Konfigurasi Hardware MAX30102

Sensor diinisialisasi pada bus I2C Fast Mode (`400 kHz`) dengan `sensor.setup(0x1F, 4, 2, 200, 411, 4096)`:
- **Sample Rate:** `200 Hz` dengan `sampleAverage = 4` -> **50 Hz efektif** (`SAMPLE_PERIOD_MS = 20 ms`).
- **LED Mode:** `2` (Red + IR), **Pulse Width:** `411 µs` (resolusi ADC 18-bit), **ADC Range:** `4096`.
- **Pulse Amplitude:** `IR = 0x1F`, `Green = 0`, dan `Red = 0x1F` (seimbang untuk SpO2 asli saat `USE_REAL_SPO2 = 1`, atau `0x0A` pada mode fallback `USE_REAL_SPO2 = 0`).

### Pipeline DSP Deteksi BPM Adaptif (50 Hz)

Algoritma `detectPpgBeat50Hz` menggantikan library `heartRate.h` (yang gagal mendeteksi detak saat amplitudo AC > 1000) dengan tahapan berjenjang:
1. **Deteksi Kontak Jari & Settling:** Memeriksa ambang inframerah `FINGER_IR_THRESHOLD = 30000`. Saat jari baru menempel, 500 ms awal memakai pelacak DC cepat (`alpha = 0.20`, lalu `0.06` saat stabil) dan transien `FINGER_SETTLE_MS = 1000 ms` diabaikan sebelum mencatat interval detak.
2. **Inversi Sinyal Sistol:** `ac = sPpgDc - irValue` (saat darah dipompa ke jari, absorpsi IR meningkat sehingga nilai IR turun dan puncak sistol menjadi positif tajam).
3. **2nd-Order Cascaded Low-Pass Filter (~3.7 Hz @ 50 Hz):** Dua filter IIR bertingkat (`alpha = 0.32`) meredam derau frekuensi tinggi serta menekan tonjolan sekunder (*dicrotic notch*).
4. **Envelope Amplitudo Adaptif (*Scale-Independent*):** Melacak kekuatan sinyal secara dinamis tanpa batas atas, membatasi lonjakan mendadak akibat hentakan jari (`> 3.5x` envelope dibatasi `2.0x`), dengan peluruhan adaptif (`0.992` normal; `0.96` bila hening > 2 detik) dan ambang puncak `max(0.42 * env, 6.0)`.
5. **Interpolasi Puncak Parabolik (~2 ms):** Mencari maksimum lokal pada 3 titik berturut-turut lalu menghitung offset sub-sampel parabolik (`[-0.5, +0.5]` sampel) untuk ketepatan waktu interval antar-detak (*RR-interval*).
6. **Refractory Period & Rentang Fisiologis:**
   - Jeda `< 333 ms` (`BEAT_MIN_DELTA_MS`, > 180 BPM / *dicrotic notch*) diabaikan **tanpa** menimpa `sLastBeatMs` agar referensi detak asli berikutnya tidak rusak.
   - Jeda `> 1500 ms` (`BEAT_MAX_DELTA_MS`, < 40 BPM) mereset titik referensi tanpa mencemari rata-rata.
   - Rentang valid: **`40.0 <= BPM <= 180.0`**. Jika tidak ada detak valid selama `> 5000 ms` (`BEAT_STALE_MS`), filter BPM direset otomatis.
7. **Penolakan *Outlier* dengan Konfirmasi 3 Detak:** Lonjakan tiba-tiba `> 22.0 BPM` (`BPM_MAX_SINGLE_JUMP`) dari baseline stabil ditolak, kecuali terjadi secara konsisten sebanyak **3 detak berturut-turut** (`BPM_OUTLIER_CONFIRM_COUNT = 3`) dalam toleransi `±15 BPM`.
8. **Trimmed Median (Interquartile Mean) + EMA:** Jendela geser **10 detak** (`BPM_WINDOW_SIZE = 10`, minimal `3` detak untuk valid) diurutkan, dipangkas kuartil bawah & atas (`count / 4` tiap sisi), dirata-ratakan, lalu diperhalus dengan EMA (`0.70 * prev + 0.30 * robustBpm`).

### Pipeline Perhitungan SpO2 Asli (Red/IR AC-DC)

Diaktifkan secara bawaan melalui `#define USE_REAL_SPO2 1` (`computeRealSpo2FromWindow`):
- **Jendela Gelombang:** Buffer sirkular **100 sampel @ 50 Hz (2 detik)**, dihitung ulang setiap **25 sampel (0.5 detik)**.
- **Linear Detrending:** Menghilangkan kemiringan (*drift*) lambat akibat perubahan tekanan jari menggunakan regresi linier *least-squares* sebelum menghitung amplitudo RMS AC (`redAc`, `irAc`).
- **Gerbang Kualitas Sinyal:**
  - DC minimum: `redMean >= 15000` dan `irMean >= 30000`.
  - *Perfusion Index* (PI): `0.0004 <= (irAc / irMean) <= 0.20`.
  - **Korelasi Fase Red & IR:** Korelasi Pearson `r >= 0.60` antara sinyal AC Red dan IR untuk menyaring artefak gerakan (*motion artifact*).
  - Rentang rasio `R = (redAc / redMean) / (irAc / irMean)` pada `[0.20, 1.50]`.
- **Kurva Kalibrasi Empiris Maxim MAX30102:**
  $$\text{SpO}_2 = -45.060 \cdot R^2 + 30.354 \cdot R + 94.845$$
  (dibatasi pada rentang fisiologis `70%..100%`).
- **Smoothing SpO2:** *Trimmed median* dari **5 estimasi terakhir** (`SPO2_MEDIAN_SIZE = 5`) dikombinasikan dengan EMA (`0.75 * prev + 0.25 * medSpo2`).
- Jika modul breakout MAX30102 memiliki LED Red yang lemah/cacat, ubah `#define USE_REAL_SPO2 0` untuk menggunakan nilai fallback `98%` saat BPM valid.

### Perbandingan Firmware Produksi vs Uji Offline

| Aspek | `health_monitor.ino` (Produksi IoT) | `health_monitor-no-iot.ino` (Uji Sensor Offline) |
| :--- | :--- | :--- |
| **Konektivitas & Keamanan** | Wi-Fi + MQTT + Ascon-AEAD128 + Ed25519 | Tidak ada (hanya Serial Monitor `115200 baud`) |
| **Arsitektur Eksekusi** | Dual-Core FreeRTOS (Core 0 FIFO + Core 1 Network/Crypto) | Single-loop sederhana |
| **Deteksi BPM** | Bandpass PPG 50 Hz adaptif + parabolik + outlier 3-detak + trimmed median 10 detak + EMA | Library `heartRate.h` (PBA) + moving average 5 sampel |
| **Ambang Jari (IR)** | `30000` + settling `1000 ms` | `20000` |
| **SpO2** | Asli (Red/IR AC-DC + linear detrending + korelasi fase) atau fallback via `USE_REAL_SPO2` | Tidak dihitung (fokus uji cepat BPM & wiring I2C) |

---

## 🖥️ Antarmuka Web Dashboard (*Clinical Admin Workspace*)

Antarmuka web dibangun menggunakan Vanilla HTML5, CSS3, dan JavaScript tanpa framework berat, dirancang mengikuti spesifikasi pada [design.md](design.md):
- **Palet Warna Mineral-Teal WCAG AA:** Mode Gelap default (`#0e191b` kanvas, `#142326` panel, `#e2ebec` teks, `#3ebed0` aksen CTA) dan Mode Terang (`#f2f6f7` kanvas, `#ffffff` panel, `#112022` teks, `#23646d` aksen CTA).
- **Navigasi Modular:** Sidebar kiri tetap (`240px`, dapat dilipat di desktop atau menjadi *drawer* geser pada layar `< 1024px`) dengan indikator status *real-time* **Broker MQTT** dan **Perangkat ESP32** di bagian bawah.
- **Top Bar & Menu Akun Pojok Kanan Atas:** Menampilkan tombol *Menu*, *breadcrumb* dinamis (`HealthGuard / Riwayat Pemeriksaan / Nama Pasien`), serta dropdown akun berisi avatar inisial, identitas pengguna, sakelar **Simulator ESP32**, tombol ganti **Mode Terang/Gelap**, pintasan **Kelola pengguna** (khusus admin), dan tombol **Keluar** dengan konfirmasi dua langkah.

### Peta Layar & Navigasi

1. **Pemantauan (`view-monitor`):**
   - Bar kontrol sesi horizontal: pemilih **Pasien** (termasuk opsi `+ Tambah pasien baru...` yang membuka dialog *Quick Add*), pemilih **Durasi sesi** (`15s` / `30s` / `60s`), input **ID perangkat**, tombol **Mulai sesi** & **Hentikan**, serta *progress bar* dan *countdown* sesi.
   - Panel kiri: **Aliran Sinyal Telemetri** berbasis Canvas 2D dengan tombol **Jeda/Lanjutkan** dan **Bersihkan**.
   - Panel kanan: **Pembacaan Sesi** proporsional (BPM, SpO2, ringkasan Min/Rata-rata/Maks selama sesi, status kontak optik MAX30102, waktu paket terakhir) dan kartu **Hasil Sesi Terakhir** dengan tombol buka ulang rincian modal.
2. **Riwayat Pemeriksaan (`view-history`):**
   - Pola **Master-Detail ketat per pasien**: panel kiri berisi daftar pasien yang dapat dicari (nama/ID) beserta jumlah sesinya; panel kanan tetap kosong hingga operator memilih satu pasien.
   - Setelah pasien dipilih, menampilkan dua tab keyboard-accessible (**Riwayat Sesi** & **Log Telemetri Mentah**), tombol **Rincian** pada tiap sesi, pembaruan baris mentah *live* jika pasien sedang diukur, dan tombol **Unduh CSV** khusus untuk tab aktif pasien tersebut.
3. **Daftar Pasien (`view-patients`):**
   - Laci formulir lipat (*collapsible sheet*) untuk **Tambah** maupun **Edit** data diri pasien sesuai KTP (Identitas Pribadi & Alamat Domisili).
   - Tabel pasien terdaftar dilengkapi aksi **Detail** (membuka modal data KTP lengkap), **Edit**, **Riwayat** (langsung membuka halaman Riwayat pasien tersebut), dan **Hapus** (konfirmasi dua langkah, dicegah jika pasien sedang dalam sesi aktif).
4. **Pengguna (`view-users` — Khusus Admin):**
   - Formulir pendaftaran akun baru (`operator` atau `admin`, validasi username `3–30` karakter `[a-z0-9_]` dan kata sandi minimal 6 karakter) serta tabel daftar akun terdaftar dengan hapus dua langkah.

### Grafik Telemetri Canvas 2D & Evaluasi Klinis Otomatis

- **Grafik Kustom Canvas 2D (`drawTelemetryPlot`):** *HiDPI / DPR-aware*, responsif dengan `ResizeObserver`, merender hingga **30 sampel terakhir** dengan sumbu kiri **BPM (`40–180`)** dan sumbu kanan **SpO2 (`75%–100%`)**, garis referensi putus-putus pada `60 BPM`, `100 BPM`, dan `95% SpO2`, serta otomatis menyesuaikan warna saat tema gelap/terang diganti.
- **Aturan Evaluasi Klinis Otomatis (Backend `finalizeSession`):**

| Kondisi Rata-Rata Sesi | Label Evaluasi (`diagnosis`) |
| :--- | :--- |
| `60 <= avg_heart_rate <= 100` **dan** `avg_spo2 >= 95` | `Normal (Tanda Vital Stabil & Optimal)` |
| `avg_spo2 < 90` | `Peringatan: Hipoksia Kritis (SpO2 < 90%)` |
| `avg_heart_rate > 100` | `Peringatan: Takikardia (HR > 100 BPM)` |
| `avg_heart_rate < 60` | `Peringatan: Bradikardia (HR < 60 BPM)` |
| Kondisi lainnya (misal `avg_spo2` 90–94% dengan HR normal) | `Perhatian: Observasi Lanjutan Diperlukan` |
| Tidak ada sampel valid BPM/SpO2 | `Data Belum Cukup` |

---

## 📡 Topik, Status & Payload MQTT

> **Catatan:** Seluruh payload JSON di bawah ini merupakan **isi plaintext sebelum dienkripsi Ascon-AEAD128 dan ditandatangani Ed25519** ke dalam format amplop `HG-v1` sebelum dikirim lewat broker MQTT.

| Topik MQTT | QoS | Pengirim | Penerima | Fungsi |
| :--- | :---: | :--- | :--- | :--- |
| `health/{device_id}/session` | `1` | Backend Server | ESP32 | Mengirim perintah mulai pengukuran (`authorized` + `duration_seconds`) atau berhenti (`stop`) |
| `health/{device_id}/status` | `0` | ESP32 / Simulator | Backend Server | Melaporkan siklus hidup perangkat, status kontak jari, galat keamanan, dan ringkasan selesai |
| `health/{device_id}/vitals` | `0` | ESP32 / Simulator | Backend Server | Mengirim paket telemetri BPM & SpO2 setiap 1 detik (1.2 detik pada simulator) selama sesi aktif |

### Daftar Nilai Status Perangkat (`health/{device_id}/status`)

| Nilai `status` | Arti / Pemicu |
| :--- | :--- |
| `online` | ESP32 terhubung ke broker MQTT (selalu dikirim dengan `seq = 1` saat *reconnect* untuk sinkronisasi *anti-replay*) |
| `ready_for_measurement` | Perintah `authorized` lolos verifikasi Ed25519 + Ascon; sensor menunggu jari |
| `measuring` | Jari terdeteksi pada sensor MAX30102 dan pengambilan sampel aktif berlangsung |
| `finger_not_detected` | Jari terlepas dari sensor selama sesi berlangsung |
| `completed` | Durasi sesi berakhir di perangkat; mengirim rata-rata sisi perangkat & memicu finalisasi di server |
| `session_stopped` | Perintah `stop` terverifikasi; sensor kembali ke mode *standby* |
| `offline` | Simulator dimatikan / perangkat terputus |
| `error` | Kesalahan format JSON atau parameter perintah tidak lengkap |
| `security_error` | Perintah ditolak karena plaintext, tanda tangan Ed25519 tidak valid, tag Ascon gagal, `device_id` tidak cocok, atau *replay attack* |

### Contoh Payload Plaintext (Isi di Dalam Amplop Terenkripsi)

- **Mulai Sesi (`health/device01/session`):**
  ```json
  {
    "status": "authorized",
    "session_id": "session-1763800000000",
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
    "session_id": "session-1763800000000",
    "finger_detected": true,
    "heart_rate_bpm": 76,
    "spo2_percent": 98,
    "hr_valid": true,
    "spo2_valid": true,
    "timestamp_ms": 45120
  }
  ```

- **Status Selesai Sesi (`health/device01/status`):**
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
├── docker-compose.yml                  # Orkestrasi 3 layanan: Mosquitto v2, MariaDB 11, Dashboard Node.js
├── .env.example                        # Template variabel lingkungan (DB, MQTT, App, Admin, Crypto)
├── .gitignore                          # Mengecualikan node_modules, .env, log, dan dashboard/data/*.json
├── design.md                           # Spesifikasi Design System Clinical Admin Workspace (WCAG AA)
├── README.md                           # Dokumentasi utama proyek
├── dashboard/                          # Aplikasi Backend & Frontend Web
│   ├── Dockerfile                      # Image Node.js 22 Alpine untuk server dashboard
│   ├── .dockerignore                   # Filter konteks build Docker
│   ├── package.json                    # Skrip (start, keygen, test) & dependensi (express, ws, mqtt, mysql2, dotenv)
│   ├── server.js                       # Server Express + WebSocket + MQTT + Averaging + Auth + DB/JSON Fallback
│   ├── flows-health-nodered.json       # Referensi flow Node-RED (legacy/opsional)
│   ├── crypto/                         # Modul Kriptografi Hibrida (Zero External Crypto Deps)
│   │   ├── ascon.js                    # Implementasi NIST SP 800-232 Ascon-AEAD128 & Ascon-Hash256
│   │   ├── eddsa.js                    # Helper RFC 8032 Ed25519 (native Node.js crypto, raw 32-byte keys)
│   │   └── secureEnvelope.js           # Protokol HG-v1 Encrypt-then-Sign, Anti-Replay, Session & Token Signing
│   ├── scripts/
│   │   └── keygen.js                   # Generator kunci .env + array C++ ESP32 (`npm run keygen`)
│   ├── test/
│   │   └── crypto.test.js              # Suite uji otomatis Ascon, RFC 8032 Ed25519, Envelope & C++ Interop (`npm test`)
│   ├── data/                           # Data runtime lokal (auto-generated, diabaikan git)
│   │   ├── health_records.json         # Fallback penyimpanan lokal jika DB_HOST kosong/tak terjangkau
│   │   └── crypto_keys.json            # Penyimpanan otomatis kunci kriptografi mode development (chmod 0600)
│   └── public/                         # Aset Frontend Clinical Admin Workspace
│       ├── index.html                  # Login, Shell Sidebar+Topbar, 4 View & 3 Native <dialog>
│       ├── style.css                   # Token tema Gelap/Terang WCAG AA, layout responsif & aksesibilitas
│       └── app.js                      # Controller Auth, Canvas 2D Plot, WebSocket, CRUD Pasien/User, CSV Export
├── database/                           # Skrip Inisialisasi Basis Data
│   └── init.sql                        # Skema DDL MariaDB/MySQL (patients KTP, sessions, measurements, users)
└── perangkat/                          # Kode Sumber Firmware Mikrokontroler ESP32
    └── firmware/
        ├── health_monitor.ino          # Firmware utama ESP32 (Dual-Core FreeRTOS + PPG/SpO2 DSP + Ascon + Ed25519)
        ├── health_monitor-no-iot.ino   # Sketch uji sensor offline MAX30102 via Serial Monitor
        ├── ascon_aead128.h             # Header-only C/C++ Ascon-AEAD128 (NIST SP 800-232)
        ├── ed25519_ref.h               # Header-only C/C++ Ed25519 + streaming SHA-512 (RFC 8032)
        └── crypto_envelope.h           # Header-only C/C++ Base64 & Amplop HG-v1 Encrypt-then-Sign
```

---

## 🗄 Skema Basis Data

Basis data utama menggunakan **MariaDB 11 / MySQL** (`database/init.sql`) dengan **4 tabel relasional** (*InnoDB*, `utf8mb4`). Saat server menyala, `server.js` melakukan *retry* koneksi hingga **20 kali** (interval 3 detik), mengeksekusi `CREATE TABLE IF NOT EXISTS` sekaligus migrasi kolom otomatis (`ALTER TABLE ... ADD COLUMN IF NOT EXISTS`) agar kompatibel dengan instalasi lama, serta menyinkronkan data pasien. Jika `DB_HOST` tidak diisi atau database tidak terjangkau, server otomatis beralih ke fallback lokal (`dashboard/data/health_records.json`).

### Diagram Relasi Entitas (ERD)

```mermaid
erDiagram
    patients ||--o{ sessions : "memiliki"
    sessions ||--o{ measurements : "merekam"

    users {
        int id PK
        varchar username UK
        varchar password_hash
        varchar full_name
        enum role
        timestamp created_at
    }

    patients {
        varchar patient_id PK
        varchar nik
        varchar display_name
        varchar birth_place
        varchar birth_date
        int birth_year
        varchar gender
        varchar blood_type
        text address
        varchar village_district
        varchar city_province
        varchar religion
        varchar marital_status
        varchar occupation
        varchar phone
        timestamp created_at
    }

    sessions {
        varchar session_id PK
        varchar patient_id FK
        varchar device_id
        int duration_seconds
        int avg_heart_rate
        int avg_spo2
        int min_heart_rate
        int max_heart_rate
        int total_samples
        varchar diagnosis
        varchar crypto_algorithm
        varchar signature_ed25519
        enum status
        timestamp started_at
        timestamp ended_at
    }

    measurements {
        bigint id PK
        varchar session_id FK
        varchar patient_id
        varchar device_id
        int heart_rate_bpm
        int spo2_percent
        tinyint finger_detected
        tinyint hr_valid
        tinyint spo2_valid
        tinyint crypto_verified
        bigint packet_seq
        timestamp measured_at
    }
```

### Rincian Tabel

1. **`users`** — Akun autentikasi operator & administrator:
   - `id` (`INT AUTO_INCREMENT PK`), `username` (`VARCHAR(64) UNIQUE`), `password_hash` (`VARCHAR(255)` — format `salt:scrypt_hex`), `full_name` (`VARCHAR(128)`), `role` (`ENUM('admin','operator')`), `created_at` (`TIMESTAMP`).
2. **`patients`** — Master identitas pasien lengkap sesuai KTP (otomatis disemai 2 pasien demo: `patient001` & `patient002`):
   - `patient_id` (`VARCHAR(64) PK`), `nik` (`VARCHAR(32)`), `display_name` (`VARCHAR(128) NOT NULL`), `birth_place` (`VARCHAR(64)`), `birth_date` (`VARCHAR(32)` — ISO `YYYY-MM-DD`), `birth_year` (`INT`), `gender` (`VARCHAR(24)`), `blood_type` (`VARCHAR(16)`), `address` (`TEXT`), `village_district` (`VARCHAR(128)`), `city_province` (`VARCHAR(128)`), `religion` (`VARCHAR(32)`), `marital_status` (`VARCHAR(32)`), `occupation` (`VARCHAR(64)`), `phone` (`VARCHAR(32)`), `created_at` (`TIMESTAMP`).
3. **`sessions`** — Riwayat sesi pengukuran berdurasi beserta ringkasan rata-rata & tanda tangan digital:
   - `session_id` (`VARCHAR(64) PK`), `patient_id` (`VARCHAR(64) FK -> patients.patient_id ON DELETE CASCADE`), `device_id` (`VARCHAR(64)`), `duration_seconds` (`INT DEFAULT 30`), `avg_heart_rate` (`INT NULL`), `avg_spo2` (`INT NULL`), `min_heart_rate` (`INT NULL`), `max_heart_rate` (`INT NULL`), `total_samples` (`INT DEFAULT 0`), `diagnosis` (`VARCHAR(128)`), `crypto_algorithm` (`VARCHAR(64)` — misal `ASCON-AEAD128+Ed25519`), `signature_ed25519` (`VARCHAR(128)` — Base64 64-byte signature), `status` (`ENUM('authorized','completed','cancelled','expired')`), `started_at`, `ended_at` (`TIMESTAMP`).
4. **`measurements`** — Log telemetri mentah per paket selama sesi:
   - `id` (`BIGINT AUTO_INCREMENT PK`), `session_id` (`VARCHAR(64) FK -> sessions.session_id ON DELETE CASCADE`), `patient_id`, `device_id` (`VARCHAR(64)`), `heart_rate_bpm`, `spo2_percent` (`INT NULL`), `finger_detected`, `hr_valid`, `spo2_valid` (`TINYINT(1)`), `crypto_verified` (`TINYINT(1)` — `1` bila lolos verifikasi Ed25519 + Ascon), `packet_seq` (`BIGINT NULL` — nomor urut paket), `measured_at` (`TIMESTAMP`).

---

## 🚀 Panduan Instalasi & Menjalankan

### Metode 1: Menggunakan Docker Compose (Direkomendasikan)

Pastikan [Docker](https://www.docker.com/) dan Docker Compose telah terpasang dan berjalan.

1. **Salin template konfigurasi `.env`:**
   ```bash
   cp .env.example .env
   ```
2. **Buat kunci kriptografi (direkomendasikan agar sinkron dengan ESP32):**
   ```bash
   cd dashboard && npm run keygen && cd ..
   ```
   Tempelkan hasil blok `.env` (`ASCON_SHARED_KEY`, `SERVER_ED25519_SEED`, `DEVICE_ED25519_PUBLIC_KEY`, `SIMULATOR_ED25519_SEED`) dan sesuaikan password DB/MQTT/Admin di file `.env`.
3. **Bangun dan jalankan seluruh kontainer:**
   ```bash
   docker compose up -d --build
   ```
4. **Verifikasi status layanan:**
   ```bash
   docker compose ps
   ```
5. **Buka Dashboard di Peramban:**
   Akses `http://localhost:3000` dan login menggunakan kredensial `ADMIN_USER` / `ADMIN_PASSWORD` dari `.env` (bawaan: `admin` / `admin123`).

Layanan yang otomatis aktif pada jaringan bridge `health-net`:
- **`health-mosquitto` (`eclipse-mosquitto:2`):** Port `1883` (volume: `mosquitto_config`, `mosquitto_data`, `mosquitto_log`).
- **`health-mariadb` (`mariadb:11`):** Port `3306` dengan *healthcheck* `mariadb-admin ping` & inisialisasi otomatis `database/init.sql` (volume: `db_data`).
- **`health-dashboard` (`node:22-alpine`):** Port `3000` menunggu `database` *healthy* (volume: `app_data` di `/app/data`).

> **Catatan Konfigurasi Mosquitto v2:** Secara default `eclipse-mosquitto:2` membatasi akses hanya dari *localhost* sampai berkas `/mosquitto/config/mosquitto.conf` pada volume `mosquitto_config` mengaktifkan `listener 1883` beserta autentikasi (`password_file` atau `allow_anonymous` untuk lab lokal). Pastikan kredensial Mosquitto cocok dengan `MQTT_USER`/`MQTT_PASS` di `.env` dan `health_monitor.ino`.

---

### Metode 2: Menjalankan Secara Manual (Development Lokal)

Cocok untuk pengembangan cepat atau pengujian menggunakan Simulator tanpa Docker (membutuhkan **Node.js v20+** / direkomendasikan **v22**):

1. **Pasang dependensi backend:**
   ```bash
   cd dashboard
   npm install
   ```
2. **Opsional — Siapkan `.env` & hasilkan kunci kriptografi:**
   ```bash
   cp ../.env.example ../.env
   npm run keygen
   ```
   *(Jika `.env` belum dikonfigurasi dan `DB_HOST` dikosongkan, server otomatis memakai penyimpanan lokal `dashboard/data/health_records.json` dan membuat kunci otomatis di `dashboard/data/crypto_keys.json`.)*
3. **Jalankan pengujian kriptografi (opsional):**
   ```bash
   npm test
   ```
4. **Jalankan server dashboard:**
   ```bash
   npm start
   ```
5. **Buka peramban:**
   Akses `http://localhost:3000` dan login menggunakan `admin` / `admin123`.

---

### Konfigurasi Variabel Lingkungan (`.env`)

Seluruh variabel yang didukung didefinisikan pada [.env.example](.env.example) dan [docker-compose.yml](docker-compose.yml):

| Variabel | Default | Keterangan |
| :--- | :--- | :--- |
| `PORT` | `3000` | Port HTTP REST API & WebSocket (`/ws`) dashboard |
| `DEFAULT_DEVICE_ID` | `device01` | ID perangkat ESP32 default |
| `MQTT_BROKER_URL` | `mqtt://localhost:1883` | URL broker MQTT (`mqtt://mosquitto:1883` di Docker Compose) |
| `MQTT_PORT` | `1883` | Port host broker MQTT pada `docker-compose.yml` |
| `MQTT_USER` | *(kosong)* | Username autentikasi broker MQTT |
| `MQTT_PASS` | *(kosong)* | Password autentikasi broker MQTT |
| `DB_HOST` | *(kosong)* | Host MariaDB/MySQL (`database` di Docker; kosong = fallback JSON lokal) |
| `DB_PORT` | `3306` | Port MariaDB/MySQL |
| `DB_NAME` | `healthguard` | Nama database |
| `DB_USER` | `healthuser` | User database |
| `DB_PASSWORD` | *(kosong)* | Password user database |
| `MYSQL_ROOT_PASSWORD` | *(wajib di Docker)* | Password root kontainer MariaDB |
| `ADMIN_USER` | `admin` | Username akun administrator bawaan |
| `ADMIN_PASSWORD` | `admin123` | Kata sandi akun administrator bawaan |
| `ADMIN_FULLNAME` | `Administrator HealthGuard` | Nama lengkap administrator bawaan |
| `CRYPTO_ENFORCE` | `true` | Jika `true`, semua paket MQTT plaintext/tanpa tanda tangan ditolak |
| `ASCON_SHARED_KEY` | *(auto-gen)* | Kunci simetris Ascon-AEAD128 (32 karakter hex / 16 byte), harus sama dengan ESP32 |
| `SERVER_ED25519_SEED` | *(auto-gen)* | Private seed Ed25519 server (64 karakter hex / 32 byte); public key-nya ditanam di ESP32 |
| `DEVICE_ED25519_PUBLIC_KEY` | *(auto-gen)* | Public key Ed25519 perangkat ESP32 default (64 karakter hex / 32 byte) |
| `SIMULATOR_ED25519_SEED` | *(auto-gen)* | Private seed Ed25519 yang dipakai simulator bawaan backend (64 karakter hex / 32 byte) |
| `DEVICE_PUBLIC_KEYS_JSON` | *(kosong)* | Peta JSON opsional multi-perangkat: `{"device01":"<64-hex>","device02":"<64-hex>"}` |

---

## 🔌 Konfigurasi Perangkat Keras & Firmware ESP32

### Kebutuhan Perangkat

1. **ESP32 DevKit V1 / NodeMCU-32S** (Dual-Core Xtensa LX6, 30 atau 38 pin)
2. **Modul Sensor MAX30102** (Pulse Oximeter & Heart-Rate Optical Sensor)
3. **Kabel Jumper** (Female-to-Female)
4. Kabel Micro-USB / USB-C data untuk *flashing* dan pemantauan *Serial Monitor*

### Wiring Diagram Pin

Hubungkan modul MAX30102 ke pin I2C default ESP32 (`I2C_SDA = 21`, `I2C_SCL = 22`):

| Pin Sensor MAX30102 | Pin ESP32 | Keterangan |
| :--- | :--- | :--- |
| **VIN / VCC** | **3V3** *(atau 5V jika modul memiliki regulator onboard)* | Catu daya sensor |
| **GND** | **GND** | Ground bersama |
| **SDA** | **GPIO 21** | I2C Data Line (Fast Mode 400 kHz) |
| **SCL** | **GPIO 22** | I2C Clock Line (Fast Mode 400 kHz) |

### Library Arduino IDE

Pastikan **ESP32 Board Package** oleh Espressif Systems telah terpasang, lalu instal **3 library** berikut melalui *Library Manager* (`Ctrl + Shift + I`):
1. **PubSubClient** oleh Nick O'Leary (Klien MQTT)
2. **ArduinoJson** oleh Benoît Blanchon (Serialisasi & parsing JSON)
3. **SparkFun MAX3010x Pulse and Proximity Sensor Library** oleh SparkFun Electronics (Driver I2C & FIFO MAX30102)

> **Catatan:** Tidak diperlukan library kriptografi tambahan di Arduino IDE. File header `ascon_aead128.h`, `ed25519_ref.h`, dan `crypto_envelope.h` sudah disertakan langsung di dalam folder [perangkat/firmware/](perangkat/firmware/). Pastikan ketiga file `.h` tersebut berada di direktori yang sama dengan `health_monitor.ino`.

### Konfigurasi & Flashing Firmware

1. Buka [perangkat/firmware/health_monitor.ino](perangkat/firmware/health_monitor.ino) di Arduino IDE.
2. Sesuaikan konfigurasi jaringan Wi-Fi, broker MQTT, dan `DEVICE_ID`:
   ```cpp
   // Konfigurasi Wi-Fi & MQTT
   const char* WIFI_SSID = "NAMA_WIFI_ANDA";
   const char* WIFI_PASS = "PASSWORD_WIFI_ANDA";

   const char* MQTT_HOST = "192.168.1.100"; // IP server broker Mosquitto
   const uint16_t MQTT_PORT = 1883;
   const char* MQTT_USER = "MQTT_USER";
   const char* MQTT_PASS = "MQTT_PASSWORD";
   const char* DEVICE_ID = "device01";
   ```
3. Tempelkan ketiga array kunci yang dihasilkan oleh `cd dashboard && npm run keygen`:
   ```cpp
   const uint8_t ASCON_SHARED_KEY[16]     = { /* 16 byte dari npm run keygen */ };
   const uint8_t DEVICE_ED25519_SEED[32]  = { /* 32 byte dari npm run keygen */ };
   const uint8_t SERVER_ED25519_PUBKEY[32] = { /* 32 byte dari npm run keygen */ };
   ```
4. Atur mode SpO2 bila diperlukan:
   ```cpp
   // 1 = Hitung SpO2 asli dari rasio AC/DC Red & IR (kurva kalibrasi Maxim)
   // 0 = Fallback 98% bila breakout sensor memiliki LED Red yang lemah
   #define USE_REAL_SPO2 1
   ```
5. Pastikan macro `SET_LOOP_TASK_STACK_SIZE(24576);` dan `mqtt.setBufferSize(2048);` tetap dipertahankan agar ESP32 memiliki *stack* cukup untuk operasi Ed25519 serta buffer MQTT cukup untuk amplop JSON terenkripsi.
6. Unggah (*Upload*) firmware ke ESP32 dan buka **Serial Monitor** pada baud rate **`115200`**. Saat *boot* berhasil, ESP32 akan mencetak `Device Ed25519 Public Key` (verifikasi kecocokannya dengan `DEVICE_ED25519_PUBLIC_KEY` di `.env`), konfirmasi deteksi MAX30102, IP Wi-Fi, dan status menunggu sesi terenkripsi.

---

## 🛠 Dokumentasi REST API & WebSocket

### REST API Endpoints

Semua endpoint bertanda **Auth** mewajibkan header `Authorization: Bearer <token>` (atau `x-auth-token` / query `?token=`). Endpoint bertanda **Admin** tambahan mewajibkan `role === "admin"`.

#### A. Autentikasi & Manajemen Pengguna

| Method | Endpoint | Akses | Deskripsi |
| :--- | :--- | :---: | :--- |
| `POST` | `/api/auth/login` | Publik | Login dengan `{ username, password }`, mengembalikan token Bearer Ed25519 (TTL 24 jam) & profil user |
| `GET` | `/api/auth/me` | Auth | Memeriksa validitas token & profil pengguna aktif |
| `POST` | `/api/auth/logout` | Publik/Auth | Mencabut (*revoke*) token Bearer aktif dari daftar sesi valid |
| `GET` | `/api/admin/users` | Admin | Mengambil daftar seluruh akun terdaftar (tanpa `password_hash`) |
| `POST` | `/api/admin/users` | Admin | Membuat akun baru `{ username, password, full_name, role }` (`admin` / `operator`) |
| `DELETE` | `/api/admin/users/:id` | Admin | Menghapus akun berdasarkan ID (menolak penghapusan akun sendiri yang sedang aktif) |

#### B. Manajemen Data Pasien (Identitas KTP)

| Method | Endpoint | Akses | Deskripsi |
| :--- | :--- | :---: | :--- |
| `GET` | `/api/patients` | Publik | Mengambil daftar pasien lengkap dengan data KTP, `total_sessions`, dan `last_session_at` |
| `POST` | `/api/patients` | Auth | Menambah pasien baru (wajib `display_name`; `patient_id` opsional/auto-slug; NIK 8–20 digit; opsional TTL, gender, gol. darah, alamat, agama, status kawin, pekerjaan, telepon) |
| `PUT` | `/api/patients/:patientId` | Auth | Memperbarui data diri KTP pasien berdasarkan `patient_id` (ID pasien bersifat tetap) |
| `DELETE` | `/api/patients/:patientId` | Auth | Menghapus pasien beserta riwayat sesi & pengukuran terkait (`CASCADE`); ditolak bila pasien sedang dalam sesi aktif |

#### C. Sesi Pengukuran & Telemetri

| Method | Endpoint | Akses | Deskripsi |
| :--- | :--- | :---: | :--- |
| `GET` | `/api/sessions/active` | Publik | Mengecek sesi pengambilan data yang sedang aktif saat ini |
| `POST` | `/api/sessions/start` | Auth | Memulai sesi berdurasi `{ patient_id, device_id, duration_seconds }` (`5–300` detik, default `30`), membatalkan sesi lama jika ada, dan mengirim perintah terenkripsi ke ESP32 |
| `POST` | `/api/sessions/stop` | Auth | Menghentikan sesi lebih awal, menghitung rata-rata sampel yang sudah masuk, menandatangani ringkasan, dan mengirim `stop` ke ESP32 |
| `GET` | `/api/sessions/history` | Publik | Mengambil riwayat rata-rata sesi; mendukung query `?patient_id=<id>&limit=50` |
| `GET` | `/api/measurements` | Publik | Mengambil log telemetri mentah terbaru; mendukung query `?patient_id=<id>&session_id=<id>&limit=50` |

#### D. Simulator & Audit Kriptografi

| Method | Endpoint | Akses | Deskripsi |
| :--- | :--- | :---: | :--- |
| `POST` | `/api/simulator/toggle` | Auth | Mengaktifkan/mematikan simulator ESP32 bawaan `{ enabled: true/false }` |
| `GET` | `/api/crypto/status` | Auth | Menampilkan suite protokol, parameter Ascon & Ed25519, public key server/simulator/perangkat terdaftar, serta statistik paket terverifikasi/ditolak |
| `GET` | `/api/sessions/:sessionId/verify` | Auth | Memverifikasi ulang tanda tangan digital Ed25519 (`signature_ed25519`) atas ringkasan sesi tersimpan di database (*tamper detection*) |

#### Contoh Respons Verifikasi Integritas Sesi (`GET /api/sessions/:sessionId/verify`)

```json
{
  "success": true,
  "session_id": "session-1763800000000",
  "signed": true,
  "valid": true,
  "crypto_algorithm": "ASCON-AEAD128+Ed25519",
  "server_public_key_hex": "<64-char hex public key server>",
  "signature_ed25519": "<base64 64-byte signature>"
}
```

### Event WebSocket Real-Time (`/ws`)

Dashboard terhubung ke `ws://<host>:<port>/ws` (atau `wss://` pada HTTPS) dengan *auto-reconnect* tiap 3 detik. Seluruh pesan berformat `{ "type": "<event>", "data": ... }`:

| Event `type` | Deskripsi Payload `data` |
| :--- | :--- |
| `init` | Status awal saat koneksi terbuka (`mqtt_connected`, `active_session`, `simulator_enabled`, `device_status`, ringkasan `crypto`) |
| `vitals` | Paket pembacaan sensor terverifikasi terbaru (`heart_rate_bpm`, `spo2_percent`, `finger_detected`, `hr_valid`, `spo2_valid`, `crypto_verified`, `packet_seq`, `measured_at`) |
| `status` | Pembaruan status perangkat ESP32/Simulator (`device_id`, `status`, `detail`, `crypto_verified`) |
| `session_update` | Objek sesi yang baru dimulai, atau `null` ketika sesi berakhir |
| `session_completed` | Ringkasan akhir sesi (`avg_heart_rate`, `min_heart_rate`, `max_heart_rate`, `avg_spo2`, `total_samples`, `diagnosis`, `signature_ed25519`) |
| `mqtt_status` | Perubahan status koneksi backend ke broker Mosquitto (`connected`, `message`) |
| `simulator_status` | Status aktif/nonaktif simulator ESP32 (`enabled`) |

---

## 🧪 Pengujian Tanpa Perangkat Fisik (Simulator Bawaan)

Anda dapat menguji seluruh alur *end-to-end*—termasuk enkripsi Ascon-AEAD128, tanda tangan Ed25519, penyimpanan database, dan grafik *real-time*—tanpa menghubungkan ESP32 fisik:

1. Buka `http://localhost:3000` dan login sebagai **Admin** (`admin` / `admin123`).
2. Klik **Menu Akun** (avatar inisial di pojok kanan atas *top bar*) lalu aktifkan sakelar **Simulator ESP32**. Status perangkat di footer *sidebar* akan berubah menjadi **Terhubung**.
3. Pada halaman **Pemantauan**, pilih pasien (misalnya *Pasien Demo 001*) atau klik `+ Tambah pasien baru...` untuk membuat subjek baru, lalu pilih durasi (misalnya **15 detik** atau **30 detik**).
4. Klik **Mulai sesi**. Selama sesi berjalan, simulator mengirimkan telemetri realistis (72–82 BPM, 96–99% SpO2) setiap 1.2 detik melewati *pipeline* enkripsi & verifikasi Ascon + Ed25519.
5. Setelah durasi selesai, modal **Rangkuman Sesi Pengukuran** muncul otomatis menampilkan hasil rata-rata dan evaluasi klinis.
6. Buka menu **Riwayat Pemeriksaan** di *sidebar*, klik nama pasien yang baru diukur untuk melihat **Riwayat Sesi**, **Log Telemetri Mentah**, dan mencoba tombol **Unduh CSV**.

---

## 🧰 Pemecahan Masalah (*Troubleshooting*)

| Gejala | Penyebab Umum | Solusi |
| :--- | :--- | :--- |
| **Status ESP32 menjadi `security_error` / paket ditolak server** | Kunci `ASCON_SHARED_KEY`, `SERVER_ED25519_PUBKEY`, atau `DEVICE_ED25519_PUBLIC_KEY` antara `.env` dan `health_monitor.ino` tidak sinkron | Jalankan ulang `cd dashboard && npm run keygen`, samakan nilai di `.env` dan `health_monitor.ino`, restart backend, lalu *flash* ulang ESP32. Cocokkan `Device Ed25519 Public Key` di Serial Monitor dengan output `GET /api/crypto/status`. |
| **ESP32 menampilkan `"Tempelkan jari pada sensor..."` padahal jari sudah menempel** | Nilai pembacaan IR di bawah `FINGER_IR_THRESHOLD` (`30000`) atau jari kurang menutup optik LED | Tempelkan ujung jari dengan tekanan ringan dan stabil (jangan terlalu keras karena menghambat aliran darah kapiler). Cek nilai `IR=` pada Serial Monitor; bila sensor breakout memiliki intensitas rendah, sesuaikan `FINGER_IR_THRESHOLD`. |
| **BPM terbaca stabil tetapi SpO2 tidak muncul / selalu `--`** | Korelasi fase Red/IR `< 0.60` (jari bergerak) atau LED Red pada modul breakout MAX30102 lemah | Jaga posisi jari diam selama minimal 2–3 detik. Jika modul breakout memiliki masalah hardware pada LED Red, ubah `#define USE_REAL_SPO2 0` di `health_monitor.ino` untuk memakai mode fallback 98%. |
| **Dashboard berjalan tetapi data tidak masuk MariaDB** | `DB_HOST` di `.env` kosong atau kredensial MariaDB salah sehingga server masuk mode *JSON fallback* | Periksa log terminal server (`[+] Berhasil terhubung ke database MySQL/MariaDB!` vs fallback lokal). Pastikan `.env` terisi benar dan kontainer `health-mariadb` berstatus `healthy`. |
| **`npm test` gagal pada tahap 4 (C++ Interop)** | Kompiler `g++` tidak ditemukan di sistem | Pasang GCC / MinGW-w64 (`g++`) dan tambahkan ke `PATH` agar uji kompilasi silang header ESP32 dapat berjalan. |

---

## ⚠️ Disclaimer & Aspek Keamanan

- **Bukan Perangkat Diagnostik Medis:** Pembacaan sensor optik MAX30102 beserta evaluasi otomatis pada HealthGuard IoT ditujukan untuk **purwarupa, edukasi, dan penelitian IoT**. Hasil pengukuran tidak boleh dijadikan pengganti diagnosis, pemeriksaan klinis, atau keputusan medis resmi oleh tenaga kesehatan profesional.
- **Praktik Keamanan Produksi:**
  - Jangan pernah menyimpan kredensial Wi-Fi, kata sandi MQTT, `.env`, atau kunci privat (`SERVER_ED25519_SEED`, `DEVICE_ED25519_SEED`, `ASCON_SHARED_KEY`, `dashboard/data/crypto_keys.json`) ke repositori publik.
  - Ganti seluruh kata sandi bawaan (`ADMIN_PASSWORD`, `DB_PASSWORD`, `MYSQL_ROOT_PASSWORD`, `MQTT_PASS`) dan pertahankan `CRYPTO_ENFORCE=true`.
  - Untuk deployment di jaringan publik, jalankan dashboard di belakang *reverse proxy* HTTPS/WSS (misalnya Nginx/Caddy) dan aktifkan TLS (`MQTTS` port 8883) pada broker Mosquitto.
