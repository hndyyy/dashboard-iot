/*
  HealthGuard IoT — Sketch Benchmark Performa CIA (S0–S4 x 31 Iterasi) untuk ESP32
  Lokasi: benchmark/esp32_benchmark_cia/esp32_benchmark_cia.ino

  Mengukur secara otomatis seluruh metrik BAB 3 Laporan Pengujian:
    - S0 (Baseline)  : Plaintext JSON tanpa kriptografi
    - S1 (Mode C)    : Confidentiality saja — Ascon-AEAD128 (NIST SP 800-232)
    - S2 (Mode I)    : Integrity saja — Ascon-Hash256 (NIST SP 800-232)
    - S3 (Mode A)    : Authentication saja — EdDSA / Ed25519 (RFC 8032)
    - S4 (Mode CIA)  : Gabungan penuh Encrypt-then-Sign (Ascon-AEAD128 + Ed25519)

  Metrik yang dicetak ke Serial Monitor (115200 baud):
    1. Tabel 3.1 — Waktu Komputasi Pengirim & Verifikasi Lokal (Avg, Min–Maks dalam us, 31 iterasi)
    2. Tabel 3.2 — Ukuran Plaintext, Ukuran Paket Akhir, Overhead (Byte & %), & Latency IoT (ms)
    3. Tabel 3.3 — Pemakaian RAM (Heap + Peak Stack dalam Byte & %), Daya (mW), & Energi per Transaksi (mJ)

  Cara pakai:
    1. Buka file ini di Arduino IDE (header ascon_aead128.h, ed25519_ref.h, crypto_envelope.h
       sudah tersedia di folder yang sama).
    2. Sesuaikan konfigurasi Wi-Fi, MQTT, dan nilai tegangan/arus (jika mengukur pakai USB Power Meter/INA219).
    3. Opsional untuk ukur Latency End-to-End asli: jalankan di PC:
         node benchmark/server_benchmark_cia.js --mqtt-echo
       lalu atur ENABLE_MQTT_LATENCY = 1. (Atau set 0 untuk benchmark offline murni tanpa Wi-Fi).
    4. Upload ke ESP32, buka Serial Monitor (115200 baud), tekan tombol RST/EN ESP32, dan rekam hasilnya.
*/

#include <WiFi.h>
#include <PubSubClient.h>
#include <esp_system.h>
#include <esp_timer.h>
#include <errno.h>
#include <math.h>
#include "crypto_envelope.h"

SET_LOOP_TASK_STACK_SIZE(24576);

// ==================== Konfigurasi Benchmark ====================
#define BENCH_ITERATIONS     31
#define ENABLE_MQTT_LATENCY  1   // 1 = Ukur latency kirim/end-to-end via Wi-Fi+MQTT; 0 = Offline murni

// Konfigurasi Wi-Fi & MQTT (samakan dengan health_monitor.ino bila ENABLE_MQTT_LATENCY = 1)
const char* WIFI_SSID  = "xiaomi";
const char* WIFI_PASS  = "1234567890";
const char* MQTT_HOST  = "103.13.207.220";
const uint16_t MQTT_PORT = 1883;
const char* MQTT_USER  = "iot_device";
const char* MQTT_PASS  = "3sp_i0t123";
const char* DEVICE_ID  = "device01";

// Parameter Pengukuran Daya (ubah sesuai pembacaan USB Power Meter / INA219 Anda;
// nilai default di bawah adalah estimasi datasheet ESP32 240 MHz @ 3.3V)
const float POWER_VOLTAGE_V = 3.30f;
const float POWER_CURRENT_MA[5] = {
  80.0f, // S0: Baseline (Plaintext)
  82.0f, // S1: Confidentiality (Ascon-AEAD128)
  81.0f, // S2: Integrity (Ascon-Hash256)
  95.0f, // S3: Authentication (Ed25519)
  98.0f  // S4: Gabungan CIA (Ascon-AEAD128 + Ed25519)
};
const uint32_t ESP32_TOTAL_SRAM_BYTES = 520UL * 1024UL; // 520 KB SRAM ESP32

// Kunci uji (sama dengan health_monitor.ino)
const uint8_t ASCON_SHARED_KEY[16] = {
  0x59, 0xd1, 0x40, 0xc3, 0xd2, 0x88, 0x37, 0x3a,
  0x2b, 0x65, 0xcf, 0x12, 0xc7, 0x9e, 0x01, 0x30
};
const uint8_t DEVICE_ED25519_SEED[32] = {
  0xc8, 0xc5, 0x3e, 0x2b, 0x2b, 0xbc, 0x0c, 0x1e,
  0x94, 0xe7, 0xa1, 0xf7, 0x6a, 0x7e, 0xcb, 0xb9,
  0x5c, 0xc5, 0xe4, 0x12, 0x7f, 0xd4, 0x44, 0x06,
  0xf9, 0x7c, 0x8e, 0xb6, 0x85, 0x37, 0x63, 0xda
};

// Contoh payload plaintext sensor MAX30102 aktual (sesuai format health_monitor.ino)
const char* SAMPLE_PLAINTEXT =
  "{\"device_id\":\"device01\",\"patient_id\":\"patient001\",\"session_id\":\"session-bench-001\","
  "\"finger_detected\":true,\"heart_rate_bpm\":78,\"spo2_percent\":98,\"hr_valid\":true,\"spo2_valid\":true,\"timestamp_ms\":45120}";

const char* BENCH_TOPIC     = "health/device01/bench";
const char* BENCH_ACK_TOPIC = "health/device01/bench_ack";
const char* VITALS_TOPIC    = "health/device01/vitals";

uint8_t deviceEdPk[32];
uint8_t deviceEdSk[64];

WiFiClient wifiClient;
PubSubClient mqtt(wifiClient);
volatile bool ackReceived = false;
int64_t ackReceivedUs = 0;
uint32_t expectedAckSeq = 0;
bool mqttReady = false;

// ==================== Ascon-Hash256 (NIST SP 800-232) untuk S2 ====================
// Bit-for-bit kompatibel dengan dashboard/crypto/ascon.js::hash256
#define ASCON_HASH256_IV 0x0000080100cc0002ULL

static void ascon_hash256_compute(const uint8_t* msg, size_t len, uint8_t out[32]) {
  uint64_t s[5] = { ASCON_HASH256_IV, 0, 0, 0, 0 };
  ascon_permute(s, 12);

  size_t i = 0;
  while (i + 8 <= len) {
    s[0] ^= ascon_load64_le(msg + i);
    ascon_permute(s, 12);
    i += 8;
  }
  size_t rem = len - i;
  s[0] ^= ascon_load_bytes_le(msg + i, rem) ^ (0x01ULL << (8 * rem));
  ascon_permute(s, 12);

  for (int b = 0; b < 4; b++) {
    ascon_store64_le(out + b * 8, s[0]);
    if (b < 3) ascon_permute(s, 12);
  }
}

static int ct_memcmp(const uint8_t* a, const uint8_t* b, size_t len) {
  uint8_t diff = 0;
  for (size_t i = 0; i < len; i++) diff |= (uint8_t)(a[i] ^ b[i]);
  return diff;
}

// ==================== Struktur Hasil Statistik ====================
struct BenchResult {
  const char* code;
  const char* label;
  double txAvgUs;
  int64_t txMinUs;
  int64_t txMaxUs;
  double rxAvgUs;
  int64_t rxMinUs;
  int64_t rxMaxUs;
  size_t plainBytes;
  size_t packetBytes;
  double overheadPct;
  double mqttSendAvgMs;
  double e2eLatencyAvgMs;
  bool hasEchoAck;
  uint32_t ramBytes;
  double ramPct;
  float powerMw;
  double energyMj;
};

BenchResult results[5];

// ==================== MQTT Callback (Untuk Echo RTT Latency) ====================
void benchMqttCallback(char* topic, byte* payload, unsigned int length) {
  if (strcmp(topic, BENCH_ACK_TOPIC) != 0) return;
  char buf[64];
  unsigned int n = (length < sizeof(buf) - 1) ? length : (sizeof(buf) - 1);
  memcpy(buf, payload, n);
  buf[n] = '\0';
  uint32_t ackSeq = (uint32_t)strtoul(buf, NULL, 10);
  if (ackSeq == expectedAckSeq) {
    ackReceivedUs = esp_timer_get_time();
    ackReceived = true;
  }
}

void tryConnectNetwork() {
#if !ENABLE_MQTT_LATENCY
  mqttReady = false;
  return;
#else
  Serial.printf("[i] Menghubungkan Wi-Fi '%s' untuk uji latency MQTT...\n", WIFI_SSID);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false); // Cegah packet drop pada hotspot HP Xiaomi/Android
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  unsigned long tStart = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - tStart) < 15000) {
    delay(250);
    Serial.print(".");
  }
  Serial.println();
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("[!] Wi-Fi tidak tersambung (timeout 15s). Lanjut benchmark offline tanpa latency MQTT.");
    mqttReady = false;
    return;
  }
  Serial.print("[+] Wi-Fi IP: ");
  Serial.print(WiFi.localIP());
  Serial.print(" | Gateway: ");
  Serial.print(WiFi.gatewayIP());
  Serial.print(" | RSSI: ");
  Serial.printf("%d dBm\n", WiFi.RSSI());

  // Beri jeda 2 detik agar routing/NAT hotspot stabil sebelum koneksi TCP
  Serial.println("[i] Menunggu jaringan stabil (2 detik)...");
  delay(2000);

  // Parse IP eksplisit agar melewati DNS lookup & uji koneksi TCP mentah terlebih dahulu
  IPAddress mqttIp;
  bool isIp = mqttIp.fromString(MQTT_HOST);

  bool tcpOk = false;
  for (int tcpTry = 1; tcpTry <= 5; tcpTry++) {
    Serial.printf("[i] Menguji TCP ke %s:%u (percobaan %d/5, timeout 10s)...\n", MQTT_HOST, MQTT_PORT, tcpTry);
    WiFiClient probeClient;
    tcpOk = isIp
      ? probeClient.connect(mqttIp, MQTT_PORT, 10000)
      : probeClient.connect(MQTT_HOST, MQTT_PORT, 10000);
    if (tcpOk) {
      probeClient.stop();
      Serial.printf("[+] TCP ke %s:%u BERHASIL!\n", MQTT_HOST, MQTT_PORT);
      break;
    }
    Serial.printf("[!] TCP %d/5 gagal (errno=%d). Coba lagi dalam 3 detik...\n", tcpTry, errno);
    delay(3000);
  }
  if (!tcpOk) {
    Serial.printf("[!] TCP ke %s:%u tetap GAGAL setelah 5 percobaan. Cek internet hotspot '%s'.\n",
                  MQTT_HOST, MQTT_PORT, WIFI_SSID);
    mqttReady = false;
    return;
  }

  if (isIp) {
    mqtt.setServer(mqttIp, MQTT_PORT);
  } else {
    mqtt.setServer(MQTT_HOST, MQTT_PORT);
  }
  mqtt.setCallback(benchMqttCallback);
  mqtt.setBufferSize(2048);
  mqtt.setKeepAlive(60); // Naikkan dari default 15s -> 60s agar tidak timeout saat S3/S4 Ed25519
  mqtt.setSocketTimeout(10);

  String cid = String("bench-") + DEVICE_ID + "-" + String((uint32_t)ESP.getEfuseMac(), HEX);
  for (int attempt = 1; attempt <= 5; attempt++) {
    Serial.printf("[i] Menghubungkan MQTT (%d/5)...\n", attempt);
    if (mqtt.connect(cid.c_str(), MQTT_USER, MQTT_PASS)) {
      mqtt.subscribe(BENCH_ACK_TOPIC);
      mqttReady = true;
      Serial.println("[+] MQTT Broker terhubung! Latency kirim & echo end-to-end aktif.");
      return;
    }
    Serial.printf("[!] Percobaan MQTT %d/5 gagal (state=%d). Coba lagi dalam 3 detik...\n", attempt, mqtt.state());
    delay(3000);
  }
  Serial.println("[!] Gagal konek MQTT setelah 5 percobaan. Lanjut benchmark offline.");
  mqttReady = false;
#endif
}

// Kirim paket ke topik benchmark dan ukur waktu kirim + optional echo RTT dari server_benchmark_cia.js --mqtt-echo
void measureMqttLatency(const char* modeTag, uint32_t seq, const char* payloadStr, double* outSendMs, double* outE2eMs, bool* outGotAck) {
  *outSendMs = 0.0;
  *outE2eMs = 0.0;
  *outGotAck = false;
  if (!mqttReady || !mqtt.connected()) return;

  // Format wrapper topik benchmark: "<mode>|<seq>|<payload>"
  static char wireBuf[1700];
  int n = snprintf(wireBuf, sizeof(wireBuf), "%s|%lu|%s", modeTag, (unsigned long)seq, payloadStr);
  if (n <= 0 || (size_t)n >= sizeof(wireBuf)) return;

  ackReceived = false;
  expectedAckSeq = seq;

  int64_t t0 = esp_timer_get_time();
  bool ok = mqtt.publish(BENCH_TOPIC, wireBuf);
  int64_t tPub = esp_timer_get_time();
  if (!ok) return;

  *outSendMs = (double)(tPub - t0) / 1000.0;

  // Tunggu balasan echo dari server_benchmark_cia.js --mqtt-echo (maks 400 ms)
  unsigned long waitStart = millis();
  while (!ackReceived && (millis() - waitStart) < 400) {
    mqtt.loop();
    delay(1);
  }
  if (ackReceived) {
    // RTT / 2 untuk estimasi one-way network + waktu verifikasi server
    *outE2eMs = (double)(ackReceivedUs - t0) / 2000.0;
    *outGotAck = true;
  }
}

// ==================== Runner Per Skenario (S0–S4) ====================
// Jalankan di task FreeRTOS terpisah agar puncak pemakaian stack tiap skenario terukur akurat
struct ScenarioArg {
  int modeIdx;
  TaskHandle_t callerTask;
};

static void runScenarioImpl(int modeIdx) {
  static const char* CODES[5]  = { "S0", "S1", "S2", "S3", "S4" };
  static const char* LABELS[5] = {
    "Baseline (Plaintext)",
    "Confidentiality (Ascon-AEAD128)",
    "Integrity (Ascon-Hash256)",
    "Authentication (Ed25519)",
    "Gabungan CIA (Ascon+Ed25519)"
  };

  const size_t ptLen = strlen(SAMPLE_PLAINTEXT);
  uint32_t freeHeapBefore = ESP.getFreeHeap();
  UBaseType_t stackStartWords = uxTaskGetStackHighWaterMark(NULL);

  int64_t txSum = 0, txMin = INT64_MAX, txMax = 0;
  int64_t rxSum = 0, rxMin = INT64_MAX, rxMax = 0;
  double sendMsSum = 0.0, e2eMsSum = 0.0;
  int sendCount = 0, ackCount = 0;
  size_t lastPacketBytes = ptLen;

  uint8_t nonce[16];
  uint8_t ct[512];
  uint8_t tag[16];
  uint8_t ptOut[512];
  uint8_t hashOut[32];
  uint8_t hashCheck[32];
  uint8_t sigOut[64];
  char nonceB64[32], ctB64[700], tagB64[32], hashB64[64], sigB64[96];
  char packetBuf[1536];

  for (int iter = 1; iter <= BENCH_ITERATIONS; iter++) {
    uint32_t seq = (uint32_t)(modeIdx * 100 + iter);
    esp_fill_random(nonce, sizeof(nonce));

    int64_t tTx0 = 0, tTx1 = 0, tRx0 = 0, tRx1 = 0;

    if (modeIdx == 0) {
      // S0: Baseline Plaintext
      tTx0 = esp_timer_get_time();
      memcpy(packetBuf, SAMPLE_PLAINTEXT, ptLen + 1);
      tTx1 = esp_timer_get_time();
      lastPacketBytes = ptLen;

      tRx0 = esp_timer_get_time();
      memcpy(ptOut, packetBuf, ptLen);
      tRx1 = esp_timer_get_time();
    } else if (modeIdx == 1) {
      // S1: Confidentiality saja (Ascon-AEAD128 encrypt/decrypt)
      tTx0 = esp_timer_get_time();
      ascon_aead128_encrypt(ASCON_SHARED_KEY, nonce, NULL, 0,
                            (const uint8_t*)SAMPLE_PLAINTEXT, ptLen, ct, tag);
      hg_base64_encode(nonce, 16, nonceB64, sizeof(nonceB64));
      hg_base64_encode(ct, ptLen, ctB64, sizeof(ctB64));
      lastPacketBytes = (size_t)snprintf(packetBuf, sizeof(packetBuf),
        "{\"alg\":\"ASCON-AEAD128\",\"nonce\":\"%s\",\"ct\":\"%s\"}", nonceB64, ctB64);
      tTx1 = esp_timer_get_time();

      tRx0 = esp_timer_get_time();
      ascon_aead128_decrypt(ASCON_SHARED_KEY, nonce, NULL, 0, ct, ptLen, tag, ptOut);
      tRx1 = esp_timer_get_time();
    } else if (modeIdx == 2) {
      // S2: Integrity saja (Ascon-Hash256)
      tTx0 = esp_timer_get_time();
      ascon_hash256_compute((const uint8_t*)SAMPLE_PLAINTEXT, ptLen, hashOut);
      hg_base64_encode(hashOut, 32, hashB64, sizeof(hashB64));
      lastPacketBytes = (size_t)snprintf(packetBuf, sizeof(packetBuf),
        "{\"alg\":\"ASCON-Hash256\",\"data\":%s,\"hash\":\"%s\"}", SAMPLE_PLAINTEXT, hashB64);
      tTx1 = esp_timer_get_time();

      tRx0 = esp_timer_get_time();
      ascon_hash256_compute((const uint8_t*)SAMPLE_PLAINTEXT, ptLen, hashCheck);
      volatile int ok = (ct_memcmp(hashOut, hashCheck, 32) == 0);
      (void)ok;
      tRx1 = esp_timer_get_time();
    } else if (modeIdx == 3) {
      // S3: Authentication saja (Ed25519 sign/verify atas plaintext)
      tTx0 = esp_timer_get_time();
      ed25519_sign(sigOut, (const uint8_t*)SAMPLE_PLAINTEXT, ptLen, deviceEdSk);
      hg_base64_encode(sigOut, 64, sigB64, sizeof(sigB64));
      lastPacketBytes = (size_t)snprintf(packetBuf, sizeof(packetBuf),
        "{\"sig_alg\":\"Ed25519\",\"data\":%s,\"sig\":\"%s\"}", SAMPLE_PLAINTEXT, sigB64);
      tTx1 = esp_timer_get_time();

      tRx0 = esp_timer_get_time();
      volatile int ok = ed25519_verify(sigOut, (const uint8_t*)SAMPLE_PLAINTEXT, ptLen, deviceEdPk);
      (void)ok;
      tRx1 = esp_timer_get_time();
    } else {
      // S4: Gabungan CIA penuh (Ascon-AEAD128 + Ed25519 Encrypt-then-Sign amplop HG-v1)
      tTx0 = esp_timer_get_time();
      int envLen = hg_wrap_envelope(
        VITALS_TOPIC, DEVICE_ID, seq,
        ASCON_SHARED_KEY, nonce, deviceEdSk,
        SAMPLE_PLAINTEXT, packetBuf, sizeof(packetBuf)
      );
      tTx1 = esp_timer_get_time();
      lastPacketBytes = (envLen > 0) ? (size_t)envLen : 0;

      // Ekstrak field untuk uji unwrap penerima di ESP32
      const char* pN = strstr(packetBuf, "\"nonce\":\"") + 9;
      const char* pC = strstr(packetBuf, "\"ct\":\"") + 6;
      const char* pT = strstr(packetBuf, "\"tag\":\"") + 7;
      const char* pS = strstr(packetBuf, "\"sig\":\"") + 7;
      size_t lN = (size_t)(strchr(pN, '"') - pN);
      size_t lC = (size_t)(strchr(pC, '"') - pC);
      size_t lT = (size_t)(strchr(pT, '"') - pT);
      size_t lS = (size_t)(strchr(pS, '"') - pS);
      memcpy(nonceB64, pN, lN); nonceB64[lN] = '\0';
      memcpy(ctB64, pC, lC);    ctB64[lC] = '\0';
      memcpy(tagB64, pT, lT);   tagB64[lT] = '\0';
      memcpy(sigB64, pS, lS);   sigB64[lS] = '\0';

      tRx0 = esp_timer_get_time();
      volatile int ptRes = hg_unwrap_envelope_fields(
        VITALS_TOPIC, DEVICE_ID, seq,
        nonceB64, ctB64, tagB64, sigB64,
        ASCON_SHARED_KEY, deviceEdPk,
        (char*)ptOut, sizeof(ptOut)
      );
      (void)ptRes;
      tRx1 = esp_timer_get_time();
    }

    int64_t txDt = tTx1 - tTx0;
    int64_t rxDt = tRx1 - tRx0;
    txSum += txDt; if (txDt < txMin) txMin = txDt; if (txDt > txMax) txMax = txDt;
    rxSum += rxDt; if (rxDt < rxMin) rxMin = rxDt; if (rxDt > rxMax) rxMax = rxDt;

    if (mqttReady) {
      mqtt.loop();
      double sMs = 0.0, eMs = 0.0;
      bool gotAck = false;
      measureMqttLatency(CODES[modeIdx], seq, packetBuf, &sMs, &eMs, &gotAck);
      if (sMs > 0.0) { sendMsSum += sMs; sendCount++; }
      if (gotAck)    { e2eMsSum += eMs;  ackCount++;  }
    }
    yield();
  }

  UBaseType_t stackEndWords = uxTaskGetStackHighWaterMark(NULL);
  uint32_t freeHeapAfter = ESP.getFreeHeap();
  // Pada ESP32 FreeRTOS, uxTaskGetStackHighWaterMark mengembalikan satuan byte (ESP-IDF)
  uint32_t stackUsedBytes = (stackStartWords > stackEndWords) ? (uint32_t)(stackStartWords - stackEndWords) : 0;
  uint32_t heapDelta = (freeHeapBefore > freeHeapAfter) ? (freeHeapBefore - freeHeapAfter) : 0;
  uint32_t ramUsed = stackUsedBytes + heapDelta + (uint32_t)lastPacketBytes;

  BenchResult& r = results[modeIdx];
  r.code = CODES[modeIdx];
  r.label = LABELS[modeIdx];
  r.txAvgUs = (double)txSum / (double)BENCH_ITERATIONS;
  r.txMinUs = txMin;
  r.txMaxUs = txMax;
  r.rxAvgUs = (double)rxSum / (double)BENCH_ITERATIONS;
  r.rxMinUs = rxMin;
  r.rxMaxUs = rxMax;
  r.plainBytes = ptLen;
  r.packetBytes = lastPacketBytes;
  r.overheadPct = ((double)((int)lastPacketBytes - (int)ptLen) / (double)ptLen) * 100.0;
  r.mqttSendAvgMs = (sendCount > 0) ? (sendMsSum / (double)sendCount) : 0.0;
  r.hasEchoAck = (ackCount > 0);
  r.e2eLatencyAvgMs = r.hasEchoAck
    ? (e2eMsSum / (double)ackCount) + (r.txAvgUs / 1000.0)
    : (r.txAvgUs / 1000.0) + r.mqttSendAvgMs;
  r.ramBytes = ramUsed;
  r.ramPct = ((double)ramUsed / (double)ESP32_TOTAL_SRAM_BYTES) * 100.0;
  r.powerMw = POWER_VOLTAGE_V * POWER_CURRENT_MA[modeIdx];
  // Energi per transaksi (mJ) = Daya (mW) * Waktu komputasi pengirim (detik)
  r.energyMj = (double)r.powerMw * (r.txAvgUs / 1000000.0);
}

void scenarioTaskWrapper(void* pvParam) {
  ScenarioArg* arg = (ScenarioArg*)pvParam;
  runScenarioImpl(arg->modeIdx);
  xTaskNotifyGive(arg->callerTask);
  vTaskDelete(NULL);
}

void printSummaryTables() {
  Serial.println("\n============================================================================================");
  Serial.printf(" HASIL BENCHMARK PERFORMA ESP32 (CPU %lu MHz | Total SRAM 520 KB | %d Iterasi/Skenario)\n",
                (unsigned long)getCpuFrequencyMhz(), BENCH_ITERATIONS);
  Serial.println("============================================================================================");

  Serial.println("\n[TABEL 3.1] Waktu Komputasi Sisi Pengirim (ESP32) — 31 Iterasi");
  Serial.println("| Mode | Deskripsi | Iterasi | Avg Pengirim (us) | Min-Maks Pengirim (us) | Avg Verify ESP32 (us) |");
  Serial.println("|------|-----------|---------|-------------------|------------------------|-----------------------|");
  for (int i = 0; i < 5; i++) {
    const BenchResult& r = results[i];
    Serial.printf("| %s   | %-31s | %2d      | %17.2f | %9lld - %-10lld | %21.2f |\n",
                  r.code, r.label, BENCH_ITERATIONS, r.txAvgUs,
                  (long long)r.txMinUs, (long long)r.txMaxUs, r.rxAvgUs);
  }

  Serial.println("\n[TABEL 3.2] Overhead Ukuran Paket & Latency IoT");
  Serial.println("| Mode | Plaintext (B) | Paket Akhir (B) | Overhead (B / %)      | Latency Kirim MQTT (ms) | Est. E2E Latency (ms) |");
  Serial.println("|------|---------------|-----------------|-----------------------|-------------------------|-----------------------|");
  for (int i = 0; i < 5; i++) {
    const BenchResult& r = results[i];
    int diffB = (int)r.packetBytes - (int)r.plainBytes;
    Serial.printf("| %s   | %13u | %15u | +%4d B (%6.2f%%)    | %23.3f | %21.3f |\n",
                  r.code, (unsigned)r.plainBytes, (unsigned)r.packetBytes,
                  diffB, r.overheadPct, r.mqttSendAvgMs, r.e2eLatencyAvgMs);
  }
  if (!mqttReady) {
    Serial.println("  * Catatan: MQTT offline -> Latency Kirim = 0 ms; aktifkan Wi-Fi/MQTT + server_benchmark_cia.js --mqtt-echo untuk E2E nyata.");
  } else if (!results[4].hasEchoAck) {
    Serial.println("  * Catatan: Jalankan `node benchmark/server_benchmark_cia.js --mqtt-echo` di PC untuk mengukur Echo E2E Latency nyata.");
  }

  Serial.println("\n[TABEL 3.3] Penggunaan Memory RAM & Konsumsi Daya / Energi");
  Serial.println("| Mode | RAM Terpakai (B) | RAM / 520KB (%) | Tegangan & Arus   | Daya (mW) | Energi / Transaksi (mJ) |");
  Serial.println("|------|------------------|-----------------|-------------------|-----------|-------------------------|");
  for (int i = 0; i < 5; i++) {
    const BenchResult& r = results[i];
    Serial.printf("| %s   | %16lu | %14.3f%% | %.2f V / %5.1f mA | %9.2f | %23.6f |\n",
                  r.code, (unsigned long)r.ramBytes, r.ramPct,
                  POWER_VOLTAGE_V, POWER_CURRENT_MA[i], r.powerMw, r.energyMj);
  }
  Serial.printf("\n[Info Heap ESP32] Free Heap Saat Ini: %lu Byte | Min Free Heap: %lu Byte\n",
                (unsigned long)ESP.getFreeHeap(), (unsigned long)ESP.getMinFreeHeap());
  Serial.println("============================================================================================");
  Serial.println("Benchmark selesai! Tekan tombol RST/EN pada ESP32 untuk mengulang.");
}

void setup() {
  Serial.begin(115200);
  delay(1200);
  Serial.println("\n=== HealthGuard IoT — ESP32 CIA Benchmark (S0–S4 x 31 Iterasi) ===");
  ed25519_keypair_from_seed(deviceEdPk, deviceEdSk, DEVICE_ED25519_SEED);
  tryConnectNetwork();

  for (int m = 0; m < 5; m++) {
    Serial.printf("[*] Menjalankan skenario S%d (%d iterasi)...\n", m, BENCH_ITERATIONS);
    ScenarioArg arg = { m, xTaskGetCurrentTaskHandle() };
    xTaskCreatePinnedToCore(
      scenarioTaskWrapper,
      "BenchTask",
      24576,
      &arg,
      2,
      NULL,
      1
    );
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
  }

  printSummaryTables();
}

void loop() {
  if (mqttReady && mqtt.connected()) mqtt.loop();
  delay(100);
}
