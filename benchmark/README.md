# Benchmark Performa & Uji Keamanan CIA — HealthGuard IoT

Folder ini dipisahkan dari kode produksi (`perangkat/firmware/` dan `dashboard/`) khusus untuk mengambil data kuantitatif **BAB 3 (Tabel 3.1, 3.2, 3.3)**, **BAB 4 (Tabel 4.1)**, dan merekam **`Video_Pengujian_KelompokAnda_MAX30102.mp4`**.

---

## Struktur Folder `benchmark/`

- `esp32_benchmark_cia/esp32_benchmark_cia.ino` — Sketch Arduino IDE untuk mengukur **S0–S4 × 31 iterasi** di sisi **ESP32 Pengirim** (Waktu `µs`, Ukuran Paket & Overhead `Byte/%`, Latency MQTT `ms`, RAM Heap+Stack `Byte/%`, Daya `mW`, dan Energi `mJ`). Header `ascon_aead128.h`, `ed25519_ref.h`, dan `crypto_envelope.h` sudah disertakan agar langsung bisa dikompilasi di Arduino IDE.
- `server_benchmark_cia.js` — Benchmark sisi **Penerima Node.js** (**S0–S4 × 31 iterasi**) + mode `--mqtt-echo` untuk mengukur **End-to-End Latency** asli bersama ESP32.
- `security_test_cia.js` — Uji ketahanan keamanan aktif **Uji 1 s.d. Uji 5** (Normal CIA, Sniffing Ciphertext, Tampering 1-bit, Spoofing Kunci Palsu, Replay Attack) secara lokal maupun `--live` langsung ke broker MQTT & server dashboard aktif.

---

## Langkah Pengambilan Data & Rekaman Video

### A. Pengujian Performa S0–S4 × 31 Iterasi (BAB 3)

1. **Benchmark Penerima (Node.js — Tabel 3.1 kolom Penerima & Tabel 3.2 Overhead):**
   ```bash
   node benchmark/server_benchmark_cia.js
   ```
2. **Benchmark Pengirim (ESP32 — Tabel 3.1 kolom Pengirim, Tabel 3.2 Latency, Tabel 3.3 RAM & Daya):**
   - *(Opsional untuk End-to-End Latency MQTT asli)* Jalankan echo listener di PC terlebih dahulu:
     ```bash
     node benchmark/server_benchmark_cia.js --mqtt-echo
     ```
   - Buka `benchmark/esp32_benchmark_cia/esp32_benchmark_cia.ino` di Arduino IDE.
   - Jika Anda mengukur arus/tegangan dengan **USB Power Meter / INA219**, isi nilainya di `POWER_VOLTAGE_V` dan `POWER_CURRENT_MA[5]` di bagian atas sketch.
   - Upload ke ESP32 -> buka **Serial Monitor (`115200 baud`)** -> tekan tombol **RST/EN** -> tunggu tabel 3.1, 3.2, dan 3.3 tercetak penuh.

### B. Pengujian Keamanan Aktif Uji 1–5 (BAB 4)

1. **Upload balik firmware produksi** `perangkat/firmware/health_monitor.ino` ke ESP32 agar sistem kembali berjalan normal dengan Dashboard.
2. **Jalankan uji keamanan terstruktur (lokal, cetak Tabel 4.1):**
   ```bash
   node benchmark/security_test_cia.js
   ```
3. **Jalankan uji serangan live ke Broker MQTT & Server Dashboard aktif:**
   - Buka terminal 1:
     ```bash
     docker logs -f health-dashboard
     ```
   - Buka terminal 2 (opsional untuk Uji 2 Sniffing):
     ```bash
     mosquitto_sub -h <IP_BROKER> -t "health/#" -u <MQTT_USER> -P <MQTT_PASS>
     ```
   - Buka terminal 3:
     ```bash
     node benchmark/security_test_cia.js --live
     ```
   - Rekam layar ketiga terminal + Dashboard untuk `Video_Pengujian_KelompokAnda_MAX30102.mp4`.
