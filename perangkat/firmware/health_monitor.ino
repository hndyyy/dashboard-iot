/*
  ESP32 + MAX30102 + MQTT dengan Keamanan Hibrida Ascon-AEAD128 & EdDSA (Ed25519)

  Alur Keamanan (Encrypt-then-Sign):
  1. Backend mengirim perintah sesi terenkripsi Ascon-AEAD128 + ditandatangani Ed25519
     ke topik health/{device_id}/session.
  2. ESP32 memverifikasi tanda tangan Ed25519 Server -> memeriksa nomor urut (anti-replay) ->
     mendekripsi dan memverifikasi tag Ascon-AEAD128 -> menjalankan sesi pengukuran.
  3. Selama sesi aktif, ESP32 membaca FIFO sensor MAX30102 secara paralel di Core 0
     (bandpass PPG 50 Hz adaptif scale-independent, interpolasi puncak parabolik,
     refractory anti-dicrotic-notch, penolakan outlier, trimmed median 10 detak + EMA,
     serta perhitungan SpO2 asli dari rasio AC/DC Red & IR dengan detrending linier)
     agar tidak pernah terblokir oleh enkripsi Ascon-AEAD128 & tanda tangan Ed25519
     yang berjalan di Core 1 sebelum dikirim ke /vitals dan /status.

  Untuk menghasilkan kunci kriptografi yang cocok antara Backend (.env) dan ESP32:
    cd dashboard && npm run keygen

  Catatan: hasil MAX30102 adalah pembacaan prototipe, bukan diagnosis medis.
*/

#include <WiFi.h>
#include <PubSubClient.h>
#include <ArduinoJson.h>
#include <Wire.h>
#include <math.h>
#include <esp_system.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include "MAX30105.h"
#include "crypto_envelope.h"

// Perbesar stack loopTask dari default 8KB -> 24KB agar aman untuk Ascon-AEAD128 + Ed25519
SET_LOOP_TASK_STACK_SIZE(24576);

// 1 = Hitung SpO2 asli dari rasio AC/DC LED Red & IR (kurva kalibrasi Maxim)
// 0 = Gunakan nilai fallback 98% jika modul breakout tidak memiliki LED Red yang baik
#define USE_REAL_SPO2 1

// 1 = Cetak log detail Plaintext, Ciphertext (C), Tag Integritas (I), dan Signature Ed25519 (A)
//     ke Serial Monitor untuk kebutuhan demo / audit kriptografi
// 0 = Mode ringkas (tanpa detail amplop kriptografi)
#define CRYPTO_DEBUG_LOG 1

// ==================== Konfigurasi Wi-Fi & MQTT ====================
const char* WIFI_SSID = "xiaomi";
const char* WIFI_PASS = "1234567890";

const char* MQTT_HOST = "103.13.207.220";
const uint16_t MQTT_PORT = 1883;
const char* MQTT_USER = "iot_device";
const char* MQTT_PASS = "3sp_i0t123";
const char* DEVICE_ID = "device01";

// ==================== Konfigurasi Kunci Kriptografi ====================
// Ganti ketiga array kunci di bawah menggunakan keluaran perintah:
//   cd dashboard && npm run keygen
// Pastikan nilainya sama dengan ASCON_SHARED_KEY, DEVICE_ED25519_PUBLIC_KEY,
// dan SERVER_ED25519_SEED (public key-nya) pada file .env backend.

// 1. Kunci Simetris Ascon-AEAD128 (16 byte / 128-bit)
const uint8_t ASCON_SHARED_KEY[16] = {
  0x59, 0xd1, 0x40, 0xc3, 0xd2, 0x88, 0x37, 0x3a,
  0x2b, 0x65, 0xcf, 0x12, 0xc7, 0x9e, 0x01, 0x30
};

// 2. Private Seed Ed25519 Perangkat ESP32 (32 byte / 256-bit)
const uint8_t DEVICE_ED25519_SEED[32] = {
  0xc8, 0xc5, 0x3e, 0x2b, 0x2b, 0xbc, 0x0c, 0x1e,
  0x94, 0xe7, 0xa1, 0xf7, 0x6a, 0x7e, 0xcb, 0xb9,
  0x5c, 0xc5, 0xe4, 0x12, 0x7f, 0xd4, 0x44, 0x06,
  0xf9, 0x7c, 0x8e, 0xb6, 0x85, 0x37, 0x63, 0xda
};

// 3. Public Key Ed25519 Backend Server (32 byte / 256-bit) untuk memverifikasi perintah /session
const uint8_t SERVER_ED25519_PUBKEY[32] = {
  0x9d, 0x9e, 0x8c, 0xdd, 0x5c, 0x03, 0x53, 0x76,
  0xbe, 0x77, 0x61, 0xc7, 0x41, 0xe8, 0x8e, 0x7c,
  0x8b, 0x73, 0xd9, 0xed, 0x96, 0x40, 0x8d, 0x0f,
  0x3c, 0x3e, 0x09, 0x2d, 0xe4, 0x16, 0xc0, 0xc9
};

// Kunci Ed25519 perangkat yang diturunkan saat setup()
uint8_t deviceEdPublicKey[32];
uint8_t deviceEdSecretKey[64];

// Anti-replay sequence counters
uint32_t txSeqCounter = 0;
uint32_t lastServerSeq = 0;

#define I2C_SDA 21
#define I2C_SCL 22

// ==================== Konfigurasi OLED 0.96" (SSD1306 I2C 128x64) ====================
// Sambungkan paralel ke bus I2C yang sama dengan MAX30102:
//   VCC -> 3.3V | GND -> GND | SDA -> GPIO 21 | SCL -> GPIO 22
// Alamat I2C berbeda (MAX30102 = 0x57, OLED SSD1306 = 0x3C / 0x3D) dan diamankan i2cMutex.
#define OLED_WIDTH    128
#define OLED_HEIGHT   64
#define OLED_RESET    -1
#define OLED_I2C_ADDR 0x3C

Adafruit_SSD1306 display(OLED_WIDTH, OLED_HEIGHT, &Wire, OLED_RESET);
bool oledReady = false;
SemaphoreHandle_t i2cMutex = NULL;
unsigned long lastOledUpdateMs = 0;
const unsigned long OLED_UPDATE_INTERVAL_MS = 500;
bool showingFinalResult = false;

MAX30105 sensor;
WiFiClient wifiClient;
PubSubClient mqtt(wifiClient);

String activeSession = "";
String activePatient = "";
volatile bool measurementAuthorized = false;
volatile uint32_t sensorResetNonce = 0;
bool sensorReady = false;
unsigned long sessionStartMs = 0;
unsigned long sessionDurationMs = 30000; // Durasi pengambilan data (default 30 detik)

// ==================== Parameter Filter BPM & SpO2 ====================
const uint32_t FINGER_IR_THRESHOLD = 30000;     // Ambang deteksi jari pada sensor IR
const unsigned long FINGER_SETTLE_MS = 1000;    // Abaikan transien 1 detik pertama saat jari baru menempel
const unsigned long SAMPLE_PERIOD_MS = 20;      // 200 Hz / 4 sampleAverage = 50 Hz (20 ms/sampel)
const unsigned long BEAT_MIN_DELTA_MS = 333;    // Refractory period (<333ms = >180 BPM / dicrotic notch)
const unsigned long BEAT_MAX_DELTA_MS = 1500;   // >1500ms = <40 BPM (detak terlewat terlalu lama)
const unsigned long BEAT_STALE_MS = 5000;       // Reset HR jika tidak ada detak valid > 5 detik

const uint8_t BPM_WINDOW_SIZE = 10;             // Jendela 10 detak terakhir untuk median/trimmed mean
const uint8_t BPM_MIN_VALID_SAMPLES = 3;        // Minimal 3 detak valid sebelum BPM dinyatakan stabil
const float BPM_MAX_SINGLE_JUMP = 22.0f;        // Tolak lonjakan >22 BPM dalam 1 detak (outlier)
const uint8_t BPM_OUTLIER_CONFIRM_COUNT = 3;    // Terima perubahan besar hanya jika konsisten 3 detak berturut-turut

const uint16_t SPO2_WINDOW_SIZE = 100;          // 100 sampel @ 50 Hz = 2 detik gelombang PPG
const uint16_t SPO2_UPDATE_STEP = 25;           // Hitung ulang SpO2 tiap 25 sampel (0.5 detik)
const uint8_t SPO2_MEDIAN_SIZE = 5;             // Median dari 5 estimasi SpO2 terakhir

// Snapshot data sensor lintas core (diisi sensorTask di Core 0, dibaca loopTask di Core 1)
struct VitalsSnapshot {
  bool fingerDetected;
  bool hrValid;
  bool spo2Valid;
  int instantBpm;
  int avgBpm;
  int spo2Percent;
  uint32_t lastIr;
  int acAmplitude;
};

portMUX_TYPE sensorMux = portMUX_INITIALIZER_UNLOCKED;
VitalsSnapshot sharedVitals = { false, false, false, 0, 0, -1, 0, 0 };
TaskHandle_t sensorTaskHandle = NULL;

// Timing MQTT Publish & Serial Log (khusus loopTask / Core 1)
unsigned long lastPublishMs = 0;
const unsigned long PUBLISH_INTERVAL_MS = 1000; // Interval kirim telemetri setiap 1 detik selama sesi
unsigned long lastSerialLogMs = 0;
bool lastFingerState = false;

// Akumulator rata-rata selama durasi sesi (misal 30 detik) di perangkat
unsigned long sessionBpmSum = 0;
unsigned long sessionSpo2Sum = 0;
unsigned int sessionHrSampleCount = 0;
unsigned int sessionSpo2SampleCount = 0;

String sessionTopic() { return String("health/") + DEVICE_ID + "/session"; }
String vitalsTopic()  { return String("health/") + DEVICE_ID + "/vitals"; }
String statusTopic()  { return String("health/") + DEVICE_ID + "/status"; }

void printHexBytes(const char* label, const uint8_t* buf, size_t len) {
  Serial.print(label);
  for (size_t i = 0; i < len; i++) {
    if (buf[i] < 0x10) Serial.print('0');
    Serial.print(buf[i], HEX);
  }
  Serial.println();
}

#if CRYPTO_DEBUG_LOG
// Helper ringan (tanpa alokasi stack besar) untuk mencetak nilai string JSON dari amplop
void printEnvelopeField(const char* label, const char* envelopeJson, const char* keyToken) {
  Serial.print(label);
  const char* pos = strstr(envelopeJson, keyToken);
  if (!pos) {
    Serial.println("-");
    return;
  }
  pos += strlen(keyToken);
  const char* end = strchr(pos, '"');
  if (!end) {
    Serial.println("-");
    return;
  }
  Serial.write((const uint8_t*)pos, (size_t)(end - pos));
  Serial.println();
}
#endif

/**
 * Enkripsi payload JSON dengan Ascon-AEAD128 + tanda tangan Ed25519, lalu publish via MQTT.
 */
bool publishSecureJson(const String& topic, const char* plaintextJson) {
  if (!mqtt.connected()) return false;

  uint8_t nonce[16];
  esp_fill_random(nonce, sizeof(nonce)); // Hardware TRNG ESP32 (128-bit nonce unik)

  txSeqCounter++;
  char envelopeBuf[1536];
  int len = hg_wrap_envelope(
    topic.c_str(),
    DEVICE_ID,
    txSeqCounter,
    ASCON_SHARED_KEY,
    nonce,
    deviceEdSecretKey,
    plaintextJson,
    envelopeBuf,
    sizeof(envelopeBuf)
  );

  if (len <= 0) {
    Serial.println("[!] Gagal membungkus amplop Ascon-AEAD128 + Ed25519");
    return false;
  }

#if CRYPTO_DEBUG_LOG
  Serial.println("----------------------------------------------------------------");
  Serial.printf("[CRYPTO TX ESP32 -> Broker] Topic: %s | Device: %s | Seq: %lu\n",
                topic.c_str(), DEVICE_ID, (unsigned long)txSeqCounter);
  Serial.printf("  [1] Plaintext         : %s\n", plaintextJson);
  printEnvelopeField("  [C] Nonce (128-bit)   : ", envelopeBuf, "\"nonce\":\"");
  printEnvelopeField("  [C] Ciphertext (ct)   : ", envelopeBuf, "\"ct\":\"");
  Serial.printf("  [I] Associated Data   : HG-v1|%s|%s|%lu\n",
                topic.c_str(), DEVICE_ID, (unsigned long)txSeqCounter);
  printEnvelopeField("  [I] Integrity Tag     : ", envelopeBuf, "\"tag\":\"");
  printEnvelopeField("  [A] Ed25519 Signature : ", envelopeBuf, "\"sig\":\"");
  Serial.println("  [A] Auth Status       : SIGNED (Ascon-AEAD128 + Ed25519)");
  Serial.println("----------------------------------------------------------------");
#endif

  return mqtt.publish(topic.c_str(), envelopeBuf);
}

void publishStatus(const char* status, const char* detail) {
  if (!mqtt.connected()) return;
  StaticJsonDocument<320> doc;
  doc["device_id"] = DEVICE_ID;
  doc["status"] = status;
  doc["detail"] = detail;
  unsigned int totalSamples = (sessionHrSampleCount > sessionSpo2SampleCount)
    ? sessionHrSampleCount
    : sessionSpo2SampleCount;
  if (totalSamples > 0) {
    if (sessionHrSampleCount > 0) {
      doc["avg_heart_rate"] = (int)(sessionBpmSum / sessionHrSampleCount);
    }
    if (sessionSpo2SampleCount > 0) {
      doc["avg_spo2"] = (int)(sessionSpo2Sum / sessionSpo2SampleCount);
    }
    doc["total_samples"] = totalSamples;
  }
  char plainOut[320];
  serializeJson(doc, plainOut);
  publishSecureJson(statusTopic(), plainOut);
}

void setMeasurementState(bool authorized, bool resetFilters) {
  portENTER_CRITICAL(&sensorMux);
  if (resetFilters) {
    sensorResetNonce++;
    sharedVitals.fingerDetected = false;
    sharedVitals.hrValid = false;
    sharedVitals.spo2Valid = false;
    sharedVitals.instantBpm = 0;
    sharedVitals.avgBpm = 0;
    sharedVitals.spo2Percent = -1;
    sharedVitals.lastIr = 0;
    sharedVitals.acAmplitude = 0;
  }
  measurementAuthorized = authorized;
  portEXIT_CRITICAL(&sensorMux);
}

void resetSessionAccumulator() {
  sessionBpmSum = 0;
  sessionSpo2Sum = 0;
  sessionHrSampleCount = 0;
  sessionSpo2SampleCount = 0;
}

// ==================== Tampilan OLED 0.96" SSD1306 (Thread-Safe I2C) ====================

const char* getHealthStatusLabel(int avgBpm, int avgSpo2) {
  if (avgBpm <= 0) return "Data Kurang";
  if (avgSpo2 > 0 && avgSpo2 < 90) return "Hipoksia";
  if (avgBpm > 100) return "Takikardia";
  if (avgBpm < 60) return "Bradikardia";
  if (avgSpo2 > 0 && avgSpo2 < 95) return "Observasi";
  return "Normal";
}

void oledFlush() {
  if (!oledReady) return;
  if (i2cMutex != NULL) {
    if (xSemaphoreTake(i2cMutex, pdMS_TO_TICKS(100)) == pdTRUE) {
      display.display();
      xSemaphoreGive(i2cMutex);
    }
  } else {
    display.display();
  }
}

void oledDrawHeader(const char* title, const char* rightText) {
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, 3);
  display.print(title);
  if (rightText != NULL && strlen(rightText) > 0) {
    int16_t rx = OLED_WIDTH - (int16_t)(strlen(rightText) * 6);
    if (rx < 0) rx = 0;
    display.setCursor(rx, 3);
    display.print(rightText);
  }
  display.drawFastHLine(0, 14, OLED_WIDTH, SSD1306_WHITE);
}

void oledShowMessage(const char* header, const char* line1, const char* line2) {
  if (!oledReady) return;
  display.clearDisplay();
  oledDrawHeader(header, NULL);
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, 26);
  display.println(line1);
  if (line2 != NULL && strlen(line2) > 0) {
    display.setCursor(0, 42);
    display.println(line2);
  }
  oledFlush();
}

// Layar 1: Belum ada jari menempel -> "Tempelkan Jari"
void oledShowPlaceFinger(int remainSec) {
  if (!oledReady) return;
  char secBuf[12];
  snprintf(secBuf, sizeof(secBuf), "%ds", (remainSec > 0) ? remainSec : 0);

  display.clearDisplay();
  oledDrawHeader("SIAP UKUR", secBuf);

  display.setTextSize(2);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(10, 22);
  display.print("Tempelkan");
  display.setCursor(40, 44);
  display.print("Jari");
  oledFlush();
}

// Layar 2: Jari sudah menempel -> Rata-rata BPM selama pengukuran
void oledShowMeasuring(int runningAvgBpm, int spo2Percent, bool hrReady, int remainSec) {
  if (!oledReady) return;
  char secBuf[12];
  snprintf(secBuf, sizeof(secBuf), "%ds", (remainSec > 0) ? remainSec : 0);

  display.clearDisplay();
  oledDrawHeader("RATA-RATA BPM", secBuf);

  if (!hrReady || runningAvgBpm <= 0) {
    display.setTextSize(1);
    display.setTextColor(SSD1306_WHITE);
    display.setCursor(8, 26);
    display.print("Jari terdeteksi...");
    display.setCursor(8, 42);
    display.print("Menghitung BPM...");
  } else {
    char bpmBuf[12];
    snprintf(bpmBuf, sizeof(bpmBuf), "%d", runningAvgBpm);
    display.setTextSize(3);
    display.setTextColor(SSD1306_WHITE);
    display.setCursor(12, 22);
    display.print(bpmBuf);

    display.setTextSize(1);
    display.setCursor(12 + (int16_t)strlen(bpmBuf) * 18 + 6, 36);
    display.print("BPM");

    display.setCursor(0, 54);
    if (spo2Percent > 0) {
      display.printf("SpO2: %d%% | Mengukur", spo2Percent);
    } else {
      display.print("SpO2: --% | Mengukur");
    }
  }
  oledFlush();
}

// Layar 3: Selesai penghitungan -> Tampilkan BPM Akhir & Status
void oledShowResult(int finalAvgBpm, int finalAvgSpo2, const char* statusLabel) {
  if (!oledReady) return;
  display.clearDisplay();
  oledDrawHeader("HASIL PENGUKURAN", NULL);

  display.setTextSize(2);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, 20);
  if (finalAvgBpm > 0) {
    display.printf("BPM : %d", finalAvgBpm);
  } else {
    display.print("BPM : --");
  }

  display.setTextSize(1);
  display.setCursor(0, 41);
  if (finalAvgSpo2 > 0) {
    display.printf("SpO2  : %d%%", finalAvgSpo2);
  } else {
    display.print("SpO2  : --%");
  }

  display.setCursor(0, 53);
  display.printf("Status: %s", statusLabel);
  oledFlush();
}

void updateActiveSessionOled(bool forceNow) {
  if (!oledReady || !measurementAuthorized) return;
  unsigned long now = millis();
  if (!forceNow && (now - lastOledUpdateMs < OLED_UPDATE_INTERVAL_MS)) return;
  lastOledUpdateMs = now;

  VitalsSnapshot snap;
  portENTER_CRITICAL(&sensorMux);
  snap = sharedVitals;
  portEXIT_CRITICAL(&sensorMux);

  unsigned long elapsed = now - sessionStartMs;
  int remainSec = (elapsed < sessionDurationMs)
    ? (int)((sessionDurationMs - elapsed + 999UL) / 1000UL)
    : 0;

  if (!snap.fingerDetected) {
    oledShowPlaceFinger(remainSec);
  } else {
    int displayAvgBpm = (sessionHrSampleCount > 0)
      ? (int)(sessionBpmSum / sessionHrSampleCount)
      : (snap.hrValid ? snap.avgBpm : 0);
    int displaySpo2 = snap.spo2Valid ? snap.spo2Percent : -1;
    bool hrReady = (displayAvgBpm > 0);
    oledShowMeasuring(displayAvgBpm, displaySpo2, hrReady, remainSec);
  }
}

void mqttCallback(char* topic, byte* payload, unsigned int length) {
  String topicStr(topic);
  if (topicStr != sessionTopic()) return;

  if (length >= 1536) {
    Serial.println("[!] Amplop MQTT terlalu besar, ditolak.");
    return;
  }

  String body;
  body.reserve(length + 1);
  for (unsigned int i = 0; i < length; i++) body += (char)payload[i];

  // 1. Parse amplop keamanan Ascon-AEAD128 + Ed25519
  StaticJsonDocument<1536> envDoc;
  if (deserializeJson(envDoc, body)) {
    Serial.println("[!] JSON amplop sesi tidak valid.");
    publishStatus("error", "Invalid secure session envelope JSON");
    return;
  }

  int version = envDoc["v"] | 0;
  const char* alg = envDoc["alg"] | "";
  const char* sigAlg = envDoc["sig_alg"] | "";
  const char* envDeviceId = envDoc["device_id"] | "";
  uint32_t seq = envDoc["seq"] | 0;
  const char* nonceB64 = envDoc["nonce"] | "";
  const char* ctB64 = envDoc["ct"] | "";
  const char* tagB64 = envDoc["tag"] | "";
  const char* sigB64 = envDoc["sig"] | "";

  if (version != 1 || strcmp(alg, "ASCON-AEAD128") != 0 || strcmp(sigAlg, "Ed25519") != 0) {
    Serial.println("[!] Perintah plaintext atau algoritma tidak dikenal DITOLAK.");
    publishStatus("security_error", "Rejected unsigned/unencrypted session command");
    return;
  }

  if (strcmp(envDeviceId, DEVICE_ID) != 0) {
    Serial.println("[!] device_id pada amplop tidak cocok dengan perangkat ini.");
    publishStatus("security_error", "Envelope device_id mismatch");
    return;
  }

  // 2. Verifikasi tanda tangan Ed25519 Server & Dekripsi Ascon-AEAD128
  char decryptedJson[512];
  int ptLen = hg_unwrap_envelope_fields(
    topicStr.c_str(),
    DEVICE_ID,
    seq,
    nonceB64,
    ctB64,
    tagB64,
    sigB64,
    ASCON_SHARED_KEY,
    SERVER_ED25519_PUBKEY,
    decryptedJson,
    sizeof(decryptedJson)
  );

  if (ptLen == -2) {
    Serial.println("[!] KEAMANAN: Tanda tangan Ed25519 Server TIDAK VALID! Perintah ditolak.");
    publishStatus("security_error", "Ed25519 server signature verification failed");
    return;
  }
  if (ptLen == -3) {
    Serial.println("[!] KEAMANAN: Tag autentikasi Ascon-AEAD128 TIDAK VALID! Perintah ditolak.");
    publishStatus("security_error", "Ascon-AEAD128 authentication tag verification failed");
    return;
  }
  if (ptLen < 0) {
    Serial.println("[!] Amplop kriptografi rusak atau ukuran tidak valid.");
    publishStatus("security_error", "Malformed cryptographic envelope");
    return;
  }

  // 3. Anti-replay: pastikan nomor urut perintah dari server meningkat monoton
  if (seq <= lastServerSeq && seq != 1) {
    Serial.printf("[!] KEAMANAN: Replay attack terdeteksi (seq=%lu <= last=%lu). Ditolak.\n",
                  (unsigned long)seq, (unsigned long)lastServerSeq);
    publishStatus("security_error", "Replay attack detected on session command");
    return;
  }
  lastServerSeq = seq;

#if CRYPTO_DEBUG_LOG
  Serial.println("----------------------------------------------------------------");
  Serial.printf("[CRYPTO RX Server -> ESP32] Topic: %s | Device: %s | Seq: %lu\n",
                topicStr.c_str(), DEVICE_ID, (unsigned long)seq);
  Serial.printf("  [A] Ed25519 Signature : %s\n", sigB64);
  Serial.println("  [A] Auth Status       : VALID (Server Ed25519 + Anti-Replay OK)");
  Serial.printf("  [I] Associated Data   : HG-v1|%s|%s|%lu\n",
                topicStr.c_str(), DEVICE_ID, (unsigned long)seq);
  Serial.printf("  [I] Integrity Tag     : %s -> VALID\n", tagB64);
  Serial.printf("  [C] Nonce (128-bit)   : %s\n", nonceB64);
  Serial.printf("  [C] Ciphertext (ct)   : %s\n", ctB64);
  Serial.printf("  [C] Plaintext (Hasil) : %s\n", decryptedJson);
  Serial.println("----------------------------------------------------------------");
#endif

  // 4. Parse perintah JSON hasil dekripsi Ascon-AEAD128
  StaticJsonDocument<384> doc;
  if (deserializeJson(doc, decryptedJson)) {
    publishStatus("error", "Invalid decrypted session JSON");
    return;
  }

  const char* status = doc["status"] | "";
  if (strcmp(status, "authorized") == 0) {
    const char* sessionId = doc["session_id"] | "";
    const char* patientId = doc["patient_id"] | "";
    int durationSec = doc["duration_seconds"] | 30;

    if (strlen(sessionId) == 0 || strlen(patientId) == 0) {
      setMeasurementState(false, true);
      publishStatus("error", "session_id and patient_id are required");
      return;
    }
    activeSession = sessionId;
    activePatient = patientId;
    sessionDurationMs = (unsigned long)durationSec * 1000UL;
    sessionStartMs = millis();
    lastPublishMs = 0;
    lastSerialLogMs = 0;
    lastOledUpdateMs = 0;
    lastFingerState = false;
    showingFinalResult = false;
    resetSessionAccumulator();
    setMeasurementState(true, true);

    oledShowPlaceFinger(durationSec);
    publishStatus("ready_for_measurement", "Session verified (Ascon+Ed25519); place finger on MAX30102");
    Serial.printf("[+] Perintah terverifikasi Ed25519+Ascon! Sesi: %s | Pasien: %s | Durasi: %d detik\n",
                  activeSession.c_str(), activePatient.c_str(), durationSec);
  } else if (strcmp(status, "stop") == 0 || strcmp(status, "denied") == 0) {
    bool wasAuthorized = measurementAuthorized;
    int stopAvgBpm = (sessionHrSampleCount > 0) ? (int)(sessionBpmSum / sessionHrSampleCount) : 0;
    int stopAvgSpo2 = (sessionSpo2SampleCount > 0) ? (int)(sessionSpo2Sum / sessionSpo2SampleCount) : 0;

    setMeasurementState(false, true);
    activeSession = "";
    activePatient = "";

    if (wasAuthorized) {
      if (stopAvgBpm > 0) {
        oledShowResult(stopAvgBpm, stopAvgSpo2, getHealthStatusLabel(stopAvgBpm, stopAvgSpo2));
        showingFinalResult = true;
      } else {
        oledShowMessage("HealthGuard IoT", "Sesi Dihentikan", "Menunggu sesi...");
        showingFinalResult = false;
      }
    } else if (!showingFinalResult) {
      oledShowMessage("HealthGuard IoT", "Mode Standby", "Menunggu sesi...");
    }

    publishStatus("session_stopped", "No active measurement session; device standby");
    resetSessionAccumulator();
    Serial.println("[+] Perintah stop terverifikasi. Perangkat standby.");
  }
}

void connectWiFi() {
  if (!showingFinalResult) {
    oledShowMessage("HealthGuard IoT", "Menghubungkan", "Wi-Fi...");
  }
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("Connecting Wi-Fi");
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.print("\nWi-Fi IP: ");
  Serial.println(WiFi.localIP());
}

void connectMQTT() {
  while (!mqtt.connected()) {
    if (!showingFinalResult) {
      oledShowMessage("HealthGuard IoT", "Menghubungkan", "MQTT Broker...");
    }
    String clientId = String("health-") + DEVICE_ID + "-" + String((uint32_t)ESP.getEfuseMac(), HEX);
    if (mqtt.connect(clientId.c_str(), MQTT_USER, MQTT_PASS)) {
      mqtt.subscribe(sessionTopic().c_str());
      txSeqCounter = 0; // Reset ke 0 agar paket "online" memakai seq=1 (sinkronisasi boot di server)
      publishStatus("online", "Device connected (Ascon-AEAD128 + Ed25519 active); waiting for session");
      Serial.println("MQTT connected; menunggu sesi terenkripsi dari backend/operator.");
      if (!showingFinalResult && !measurementAuthorized) {
        oledShowMessage("HealthGuard IoT", "Mode Standby", "Menunggu sesi...");
      }
    } else {
      Serial.printf("MQTT failed, state=%d; retry in 3s\n", mqtt.state());
      delay(3000);
    }
  }
}

// ==================== Pemrosesan Sensor Real-Time (Khusus Core 0) ====================
// Seluruh variabel static di bawah hanya diakses oleh sensorTask (Core 0)
// sehingga tidak ada race condition dan tidak pernah terblokir oleh Ed25519/MQTT di Core 1.

static float sBpmWindow[BPM_WINDOW_SIZE];
static uint8_t sBpmWriteIdx = 0;
static uint8_t sBpmCount = 0;
static float sBpmSmoothed = 0.0f;
static float sLastInstantBpm = 0.0f;
static int sBeatAvg = 0;

static double sLastBeatMs = 0.0;
static unsigned long sLastValidBeatMs = 0;
static unsigned long sFingerDetectedSinceMs = 0;
static bool sFingerDetected = false;
static uint32_t sLastIrValue = 0;

// State detektor puncak PPG 50 Hz adaptif (pengganti heartRate.h agar bebas batas AC < 1000)
static bool sPpgInitialized = false;
static float sPpgDc = 0.0f;
static float sPpgLp1 = 0.0f;
static float sPpgLp2 = 0.0f;
static float sPpgPrev2 = 0.0f;
static float sPpgPrev1 = 0.0f;
static float sPpgEnv = 0.0f;
static bool sPpgEnvPrimed = false;
static uint32_t sPpgSampleCount = 0;

static uint8_t sConsecutiveOutliers = 0;
static float sLastOutlierBpm = 0.0f;
static float sOutlierBuf[BPM_OUTLIER_CONFIRM_COUNT];

static uint32_t sSpo2RedBuf[SPO2_WINDOW_SIZE];
static uint32_t sSpo2IrBuf[SPO2_WINDOW_SIZE];
static uint16_t sSpo2WriteIdx = 0;
static uint16_t sSpo2Filled = 0;
static uint16_t sSpo2NewSamples = 0;

static float sSpo2Window[SPO2_MEDIAN_SIZE];
static uint8_t sSpo2MedWriteIdx = 0;
static uint8_t sSpo2MedCount = 0;
static float sSpo2Smoothed = 0.0f;
static int sSpo2Avg = -1;

static void resetPpgDetectorLocal() {
  sPpgInitialized = false;
  sPpgDc = 0.0f;
  sPpgLp1 = 0.0f;
  sPpgLp2 = 0.0f;
  sPpgPrev2 = 0.0f;
  sPpgPrev1 = 0.0f;
  sPpgEnv = 0.0f;
  sPpgEnvPrimed = false;
  sPpgSampleCount = 0;
}

static void resetBpmFilterLocal() {
  for (uint8_t i = 0; i < BPM_WINDOW_SIZE; i++) sBpmWindow[i] = 0.0f;
  sBpmWriteIdx = 0;
  sBpmCount = 0;
  sBpmSmoothed = 0.0f;
  sLastInstantBpm = 0.0f;
  sBeatAvg = 0;
  sLastBeatMs = 0.0;
  sLastValidBeatMs = 0;
  sConsecutiveOutliers = 0;
  sLastOutlierBpm = 0.0f;
}

static void resetSpo2FilterLocal() {
  sSpo2WriteIdx = 0;
  sSpo2Filled = 0;
  sSpo2NewSamples = 0;
  for (uint8_t i = 0; i < SPO2_MEDIAN_SIZE; i++) sSpo2Window[i] = 0.0f;
  sSpo2MedWriteIdx = 0;
  sSpo2MedCount = 0;
  sSpo2Smoothed = 0.0f;
  sSpo2Avg = -1;
}

static void resetAllSensorFiltersLocal() {
  sFingerDetected = false;
  sFingerDetectedSinceMs = 0;
  sLastIrValue = 0;
  resetPpgDetectorLocal();
  resetBpmFilterLocal();
  resetSpo2FilterLocal();
}

// Menghitung trimmed mean / median agar 1-2 sampel outlier tidak menarik rata-rata
static float computeTrimmedMedian(const float* values, uint8_t count) {
  if (count == 0) return 0.0f;
  if (count > BPM_WINDOW_SIZE) count = BPM_WINDOW_SIZE;

  float sorted[BPM_WINDOW_SIZE];
  for (uint8_t i = 0; i < count; i++) sorted[i] = values[i];

  // Insertion sort (sangat cepat untuk <= 10 elemen)
  for (uint8_t i = 1; i < count; i++) {
    float key = sorted[i];
    int j = (int)i - 1;
    while (j >= 0 && sorted[j] > key) {
      sorted[j + 1] = sorted[j];
      j--;
    }
    sorted[j + 1] = key;
  }

  if (count == 1) return sorted[0];
  if (count == 2) return 0.5f * (sorted[0] + sorted[1]);
  if (count == 3) return sorted[1];
  if (count == 4) return 0.5f * (sorted[1] + sorted[2]);

  // Untuk count >= 5: pangkas kuartil bawah & atas (interquartile mean)
  uint8_t trim = count / 4; // count 5..7 -> buang 1 tiap sisi; count 8..10 -> buang 2 tiap sisi
  float sum = 0.0f;
  uint8_t used = 0;
  for (uint8_t i = trim; i < count - trim; i++) {
    sum += sorted[i];
    used++;
  }
  return (used > 0) ? (sum / (float)used) : sorted[count / 2];
}

// Menghitung SpO2 asli dari rasio AC/DC LED Red & IR dengan detrending linier + cek korelasi PPG
static bool computeRealSpo2FromWindow(float* outSpo2) {
  if (sSpo2Filled < SPO2_WINDOW_SIZE) return false;

  double redSum = 0.0;
  double irSum = 0.0;
  for (uint16_t k = 0; k < SPO2_WINDOW_SIZE; k++) {
    uint16_t idx = (sSpo2WriteIdx + k) % SPO2_WINDOW_SIZE;
    redSum += (double)sSpo2RedBuf[idx];
    irSum  += (double)sSpo2IrBuf[idx];
  }

  const double redMean = redSum / (double)SPO2_WINDOW_SIZE;
  const double irMean  = irSum  / (double)SPO2_WINDOW_SIZE;
  if (redMean < 15000.0 || irMean < (double)FINGER_IR_THRESHOLD) {
    return false;
  }

  // Linear detrending untuk menghilangkan drift lambat akibat perubahan tekanan jari
  const double iMean = 0.5 * (double)(SPO2_WINDOW_SIZE - 1);
  const double sII = (double)SPO2_WINDOW_SIZE * ((double)SPO2_WINDOW_SIZE * (double)SPO2_WINDOW_SIZE - 1.0) / 12.0;

  double redSlopeNum = 0.0;
  double irSlopeNum  = 0.0;
  for (uint16_t k = 0; k < SPO2_WINDOW_SIZE; k++) {
    uint16_t idx = (sSpo2WriteIdx + k) % SPO2_WINDOW_SIZE;
    double di = (double)k - iMean;
    redSlopeNum += di * ((double)sSpo2RedBuf[idx] - redMean);
    irSlopeNum  += di * ((double)sSpo2IrBuf[idx]  - irMean);
  }
  const double redSlope = redSlopeNum / sII;
  const double irSlope  = irSlopeNum  / sII;

  double redAcSq = 0.0;
  double irAcSq  = 0.0;
  double cross   = 0.0;
  for (uint16_t k = 0; k < SPO2_WINDOW_SIZE; k++) {
    uint16_t idx = (sSpo2WriteIdx + k) % SPO2_WINDOW_SIZE;
    double di = (double)k - iMean;
    double rr = ((double)sSpo2RedBuf[idx] - redMean) - redSlope * di;
    double ri = ((double)sSpo2IrBuf[idx]  - irMean)  - irSlope  * di;
    redAcSq += rr * rr;
    irAcSq  += ri * ri;
    cross   += rr * ri;
  }

  const double redAc = sqrt(redAcSq / (double)SPO2_WINDOW_SIZE);
  const double irAc  = sqrt(irAcSq  / (double)SPO2_WINDOW_SIZE);
  if (redAc <= 1.0 || irAc <= 1.0) {
    return false;
  }

  // Periksa perfusion index (PI) dan korelasi fase antara gelombang Red & IR
  const double piIr = irAc / irMean;
  if (piIr < 0.0004 || piIr > 0.20) {
    return false;
  }

  const double corrDenom = sqrt(redAcSq * irAcSq);
  if (corrDenom <= 0.0) return false;
  const double corr = cross / corrDenom;
  if (corr < 0.60) {
    // Gelombang Red & IR tidak sefase -> kemungkinan motion artifact (jari bergerak)
    return false;
  }

  const double ratio = (redAc / redMean) / (irAc / irMean);
  if (ratio < 0.20 || ratio > 1.50) {
    return false;
  }

  // Kurva kalibrasi empiris Maxim MAX30102: SpO2 = -45.060*R^2 + 30.354*R + 94.845
  double spo2 = (-45.060 * ratio * ratio) + (30.354 * ratio) + 94.845;
  if (spo2 < 70.0 || spo2 > 100.5) {
    return false;
  }
  if (spo2 > 100.0) spo2 = 100.0;

  *outSpo2 = (float)spo2;
  return true;
}

static void pushAcceptedBpm(float bpmValue) {
  sLastInstantBpm = bpmValue;
  sBpmWindow[sBpmWriteIdx] = bpmValue;
  sBpmWriteIdx = (sBpmWriteIdx + 1) % BPM_WINDOW_SIZE;
  if (sBpmCount < BPM_WINDOW_SIZE) sBpmCount++;

  if (sBpmCount >= BPM_MIN_VALID_SAMPLES) {
    float robustBpm = computeTrimmedMedian(sBpmWindow, sBpmCount);
    if (sBpmSmoothed <= 0.0f) {
      sBpmSmoothed = robustBpm;
    } else {
      // EMA halus (70% nilai stabil + 30% median terbaru) agar transisi mulus seperti smartwatch
      sBpmSmoothed = (0.70f * sBpmSmoothed) + (0.30f * robustBpm);
    }
    sBeatAvg = (int)lroundf(sBpmSmoothed);
  }
}

// Detektor puncak PPG 50 Hz adaptif & scale-independent (bekerja baik pada sinyal lemah maupun sangat kuat >1000)
static bool detectPpgBeat50Hz(uint32_t irValue, unsigned long sampleTs, double* outPeakTs) {
  unsigned long fingerAgeMs = sampleTs - sFingerDetectedSinceMs;

  if (!sPpgInitialized) {
    sPpgDc = (float)irValue;
    sPpgLp1 = 0.0f;
    sPpgLp2 = 0.0f;
    sPpgPrev2 = 0.0f;
    sPpgPrev1 = 0.0f;
    sPpgEnv = 0.0f;
    sPpgEnvPrimed = false;
    sPpgSampleCount = 0;
    sPpgInitialized = true;
    return false;
  }

  // Stage 1: High-pass (DC removal). Cepat pada 500 ms awal agar step saat jari menempel langsung hilang
  float dcAlpha = (fingerAgeMs < 500) ? 0.20f : 0.06f;
  sPpgDc += dcAlpha * ((float)irValue - sPpgDc);

  // Invert: saat sistol darah memompa ke jari, absorpsi IR naik -> irValue turun -> ac naik tajam
  float ac = sPpgDc - (float)irValue;

  // Stage 2: 2nd-order Low-pass (~3.7 Hz @ 50 Hz) untuk meredam noise frekuensi tinggi & dicrotic notch
  sPpgLp1 += 0.32f * (ac - sPpgLp1);
  sPpgLp2 += 0.32f * (sPpgLp1 - sPpgLp2);
  float sig = sPpgLp2;

  // Abaikan 500 ms pertama agar lonjakan saat jari menempel tidak merusak envelope adaptif
  if (fingerAgeMs < 500) {
    sPpgPrev2 = sPpgPrev1;
    sPpgPrev1 = sig;
    sPpgEnv = 0.0f;
    sPpgEnvPrimed = false;
    return false;
  }

  // Stage 3: Adaptive amplitude envelope (tanpa batas atas <1000 seperti heartRate.h)
  float absSig = fabsf(sig);
  if (!sPpgEnvPrimed) {
    sPpgEnv = absSig;
    sPpgEnvPrimed = true;
  } else {
    // Batasi lonjakan 1 sampel dari hentakan jari agar tidak "membutakan" detektor
    float cappedAbs = (sPpgEnv > 20.0f && absSig > 3.5f * sPpgEnv) ? (2.0f * sPpgEnv) : absSig;
    if (cappedAbs > sPpgEnv) {
      sPpgEnv = (0.82f * sPpgEnv) + (0.18f * cappedAbs);
    } else {
      bool quietLong = (sLastBeatMs > 0.0 && ((double)sampleTs - sLastBeatMs) > 2000.0);
      float decay = quietLong ? 0.96f : 0.992f;
      sPpgEnv = (decay * sPpgEnv) + ((1.0f - decay) * cappedAbs);
    }
  }

  bool isPeak = false;
  float thresh = (sPpgEnv * 0.42f > 6.0f) ? (sPpgEnv * 0.42f) : 6.0f;

  // Deteksi maksimum lokal pada sPpgPrev1 (1 sampel sebelum sampleTs) + interpolasi parabolik (~2 ms)
  if (sPpgSampleCount >= 2 && sPpgPrev1 > sPpgPrev2 && sPpgPrev1 >= sig && sPpgPrev1 > thresh) {
    float denom = (sPpgPrev2 - 2.0f * sPpgPrev1 + sig);
    float subOffset = 0.0f;
    if (fabsf(denom) > 1e-3f) {
      subOffset = 0.5f * (sPpgPrev2 - sig) / denom;
      if (subOffset < -0.5f) subOffset = -0.5f;
      if (subOffset > 0.5f) subOffset = 0.5f;
    }
    *outPeakTs = (double)sampleTs - (double)SAMPLE_PERIOD_MS + ((double)subOffset * (double)SAMPLE_PERIOD_MS);
    isPeak = true;
  }

  sPpgPrev2 = sPpgPrev1;
  sPpgPrev1 = sig;
  sPpgSampleCount++;
  return isPeak;
}

static void processSingleSample(uint32_t redValue, uint32_t irValue, unsigned long sampleTs) {
  sLastIrValue = irValue;

  // Filter 1: Deteksi jari menempel berdasarkan ambang IR
  if (irValue < FINGER_IR_THRESHOLD) {
    if (sFingerDetected) {
      resetAllSensorFiltersLocal();
    }
    return;
  }

  if (!sFingerDetected) {
    sFingerDetected = true;
    sFingerDetectedSinceMs = sampleTs;
    resetPpgDetectorLocal();
    resetBpmFilterLocal();
    resetSpo2FilterLocal();
  }

  // Deteksi puncak sistol PPG 50 Hz adaptif (bebas masalah batas AC < 1000 pada heartRate.h)
  double peakTs = (double)sampleTs;
  bool beatDetected = detectPpgBeat50Hz(irValue, sampleTs, &peakTs);

  if (beatDetected) {
    // Selama masa settle awal, jadikan puncak pertama sebagai referensi waktu detak
    if ((sampleTs - sFingerDetectedSinceMs) < FINGER_SETTLE_MS || sLastBeatMs <= 0.0) {
      sLastBeatMs = peakTs;
    } else {
      double delta = peakTs - sLastBeatMs;

      if (delta < (double)BEAT_MIN_DELTA_MS) {
        // Refractory period (<333ms / >180 BPM): kemungkinan dicrotic notch / noise.
        // PENTING: jangan perbarui sLastBeatMs agar jarak ke detak asli berikutnya tidak rusak!
      } else if (delta > (double)BEAT_MAX_DELTA_MS) {
        // Jeda terlalu lama (>1500ms / <40 BPM): reset titik referensi tanpa memasukkan angka ngaco
        sLastBeatMs = peakTs;
      } else {
        sLastBeatMs = peakTs;
        float calculatedBpm = (float)(60000.0 / delta);

        if (calculatedBpm >= 40.0f && calculatedBpm <= 180.0f) {
          // Filter Outlier: jika sudah punya baseline stabil, tolak lonjakan tiba-tiba > 22 BPM
          if (sBpmCount >= BPM_MIN_VALID_SAMPLES && sBeatAvg > 0 &&
              fabsf(calculatedBpm - (float)sBeatAvg) > BPM_MAX_SINGLE_JUMP) {
            if (sConsecutiveOutliers == 0 || fabsf(calculatedBpm - sLastOutlierBpm) <= 15.0f) {
              if (sConsecutiveOutliers < BPM_OUTLIER_CONFIRM_COUNT) {
                sOutlierBuf[sConsecutiveOutliers] = calculatedBpm;
              }
              sConsecutiveOutliers++;
              sLastOutlierBpm = calculatedBpm;
            } else {
              // Outlier bolak-balik (noise acak) -> reset counter konfirmasi
              sOutlierBuf[0] = calculatedBpm;
              sConsecutiveOutliers = 1;
              sLastOutlierBpm = calculatedBpm;
            }

            // Hanya terima jika perubahan besar konsisten 3 detak berturut-turut (perubahan detak asli)
            if (sConsecutiveOutliers >= BPM_OUTLIER_CONFIRM_COUNT) {
              sConsecutiveOutliers = 0;
              sBpmCount = 0;
              sBpmWriteIdx = 0;
              sBpmSmoothed = 0.0f;
              for (uint8_t k = 0; k < BPM_OUTLIER_CONFIRM_COUNT; k++) {
                pushAcceptedBpm(sOutlierBuf[k]);
              }
              sLastValidBeatMs = sampleTs;
            }
          } else {
            sConsecutiveOutliers = 0;
            pushAcceptedBpm(calculatedBpm);
            sLastValidBeatMs = sampleTs;
          }
        }
      }
    }
  }

  // Jika tidak ada detak valid > 5 detik (misal jari menekan terlalu keras menghambat aliran darah)
  if (sBeatAvg > 0 && sLastValidBeatMs > 0 && (sampleTs - sLastValidBeatMs) > BEAT_STALE_MS) {
    resetBpmFilterLocal();
  }

  // Akumulasi sampel Red & IR untuk perhitungan SpO2 asli
#if USE_REAL_SPO2
  sSpo2RedBuf[sSpo2WriteIdx] = redValue;
  sSpo2IrBuf[sSpo2WriteIdx]  = irValue;
  sSpo2WriteIdx = (sSpo2WriteIdx + 1) % SPO2_WINDOW_SIZE;
  if (sSpo2Filled < SPO2_WINDOW_SIZE) sSpo2Filled++;
  sSpo2NewSamples++;

  if (sSpo2Filled >= SPO2_WINDOW_SIZE && sSpo2NewSamples >= SPO2_UPDATE_STEP) {
    sSpo2NewSamples = 0;
    float spo2Est = 0.0f;
    if (computeRealSpo2FromWindow(&spo2Est)) {
      sSpo2Window[sSpo2MedWriteIdx] = spo2Est;
      sSpo2MedWriteIdx = (sSpo2MedWriteIdx + 1) % SPO2_MEDIAN_SIZE;
      if (sSpo2MedCount < SPO2_MEDIAN_SIZE) sSpo2MedCount++;

      float medSpo2 = computeTrimmedMedian(sSpo2Window, sSpo2MedCount);
      if (sSpo2Smoothed <= 0.0f) {
        sSpo2Smoothed = medSpo2;
      } else {
        sSpo2Smoothed = (0.75f * sSpo2Smoothed) + (0.25f * medSpo2);
      }
      int roundedSpo2 = (int)lroundf(sSpo2Smoothed);
      if (roundedSpo2 > 100) roundedSpo2 = 100;
      if (roundedSpo2 < 70) roundedSpo2 = 70;
      sSpo2Avg = roundedSpo2;
    }
  }
#else
  sSpo2Avg = (sBeatAvg > 0) ? 98 : -1;
#endif
}

// Task FreeRTOS khusus pembacaan MAX30102 di Core 0 agar tidak pernah terblokir Ed25519 / MQTT
void sensorTask(void* pvParameters) {
  (void)pvParameters;
  uint32_t handledResetNonce = 0;

  for (;;) {
    bool authorized = false;
    uint32_t targetReset = 0;

    portENTER_CRITICAL(&sensorMux);
    authorized = measurementAuthorized;
    targetReset = sensorResetNonce;
    portEXIT_CRITICAL(&sensorMux);

    if (targetReset != handledResetNonce) {
      resetAllSensorFiltersLocal();
      if (sensorReady) {
        if (i2cMutex == NULL || xSemaphoreTake(i2cMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
          sensor.clearFIFO();
          if (i2cMutex != NULL) xSemaphoreGive(i2cMutex);
        }
      }
      handledResetNonce = targetReset;
    }

    if (!authorized || !sensorReady) {
      vTaskDelay(pdMS_TO_TICKS(50));
      continue;
    }

    // Kuras seluruh sampel baru dari FIFO MAX30102 (dilindungi i2cMutex agar aman berbagi bus dengan OLED)
    if (i2cMutex == NULL || xSemaphoreTake(i2cMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
      sensor.check();
      if (i2cMutex != NULL) xSemaphoreGive(i2cMutex);
    }
    unsigned long nowMs = millis();
    while (sensor.available()) {
      uint8_t rem = sensor.available();
      unsigned long offsetMs = (rem > 1) ? ((unsigned long)(rem - 1) * SAMPLE_PERIOD_MS) : 0UL;
      unsigned long sampleTs = (nowMs >= offsetMs) ? (nowMs - offsetMs) : nowMs;

      uint32_t redValue = sensor.getFIFORed();
      uint32_t irValue  = sensor.getFIFOIR();
      sensor.nextSample();

      processSingleSample(redValue, irValue, sampleTs);
    }

    // Publikasikan snapshot secara atomik ke loopTask (Core 1)
    portENTER_CRITICAL(&sensorMux);
    if (measurementAuthorized && sensorResetNonce == handledResetNonce) {
      sharedVitals.fingerDetected = sFingerDetected;
      sharedVitals.hrValid = (sFingerDetected && sBeatAvg > 0);
      sharedVitals.spo2Valid = (sFingerDetected && sSpo2Avg > 0);
      sharedVitals.instantBpm = (int)lroundf(sLastInstantBpm);
      sharedVitals.avgBpm = sBeatAvg;
      sharedVitals.spo2Percent = sSpo2Avg;
      sharedVitals.lastIr = sLastIrValue;
      sharedVitals.acAmplitude = (int)lroundf(sPpgEnv);
    }
    portEXIT_CRITICAL(&sensorMux);

    // Polling setiap 5 ms (4x lebih cepat dari output FIFO 50 Hz / 20 ms -> jitter timing minimal)
    vTaskDelay(pdMS_TO_TICKS(5));
  }
}

void syncFingerStatusAndLog() {
  if (!measurementAuthorized || !sensorReady) return;

  VitalsSnapshot snap;
  portENTER_CRITICAL(&sensorMux);
  snap = sharedVitals;
  portEXIT_CRITICAL(&sensorMux);

  if (!snap.fingerDetected) {
    if (lastFingerState) {
      lastFingerState = false;
      Serial.println("Tempelkan jari pada sensor...");
      publishStatus("finger_not_detected", "Place finger over sensor");
      updateActiveSessionOled(true);
    }
  } else {
    if (!lastFingerState) {
      lastFingerState = true;
      Serial.println("Jari terdeteksi. Menyetabilkan pembacaan data...");
      publishStatus("measuring", "Finger detected; stabilizing vitals reading");
      updateActiveSessionOled(true);
    }

    if (millis() - lastSerialLogMs >= 1000) {
      lastSerialLogMs = millis();
      if (snap.hrValid) {
        Serial.printf("BPM Instan: %d | BPM Stabil (Median): %d | SpO2: %d%% (IR=%lu, AC=%d)\n",
                      snap.instantBpm,
                      snap.avgBpm,
                      snap.spo2Valid ? snap.spo2Percent : 0,
                      (unsigned long)snap.lastIr,
                      snap.acAmplitude);
      } else {
        Serial.printf("Menyetabilkan BPM... (SpO2: %d%%, IR=%lu, AC=%d)\n",
                      snap.spo2Valid ? snap.spo2Percent : 0,
                      (unsigned long)snap.lastIr,
                      snap.acAmplitude);
      }
    }
  }
}

void publishVitals() {
  if (!measurementAuthorized || !sensorReady) return;
  if (millis() - lastPublishMs < PUBLISH_INTERVAL_MS) return;
  lastPublishMs = millis();

  VitalsSnapshot snap;
  portENTER_CRITICAL(&sensorMux);
  snap = sharedVitals;
  portEXIT_CRITICAL(&sensorMux);

  if (snap.hrValid) {
    sessionBpmSum += (unsigned long)snap.avgBpm;
    sessionHrSampleCount++;
  }
  if (snap.spo2Valid) {
    sessionSpo2Sum += (unsigned long)snap.spo2Percent;
    sessionSpo2SampleCount++;
  }

  StaticJsonDocument<384> doc;
  doc["device_id"] = DEVICE_ID;
  doc["patient_id"] = activePatient;
  doc["session_id"] = activeSession;
  doc["finger_detected"] = snap.fingerDetected;
  doc["heart_rate_bpm"] = snap.hrValid ? snap.avgBpm : -1;
  doc["spo2_percent"] = snap.spo2Valid ? snap.spo2Percent : -1;
  doc["hr_valid"] = snap.hrValid;
  doc["spo2_valid"] = snap.spo2Valid;
  doc["timestamp_ms"] = millis();

  char plainOut[384];
  serializeJson(doc, plainOut);
  if (publishSecureJson(vitalsTopic(), plainOut)) {
    Serial.printf("[+] Published Ascon+Ed25519 vitals (seq=%lu): %s\n", (unsigned long)txSeqCounter, plainOut);
  }
}

void setup() {
  Serial.begin(115200);
  Wire.begin(I2C_SDA, I2C_SCL);
  Wire.setClock(400000);
  i2cMutex = xSemaphoreCreateMutex();

  // Inisialisasi OLED 0.96" SSD1306 (coba 0x3C, fallback 0x3D; periphBegin=false agar memakai Wire yg sudah di-init)
  if (display.begin(SSD1306_SWITCHCAPVCC, OLED_I2C_ADDR, true, false)) {
    oledReady = true;
    Serial.println("[+] OLED SSD1306 0.96\" terdeteksi (0x3C)");
  } else if (display.begin(SSD1306_SWITCHCAPVCC, 0x3D, true, false)) {
    oledReady = true;
    Serial.println("[+] OLED SSD1306 0.96\" terdeteksi (0x3D)");
  } else {
    oledReady = false;
    Serial.println("[!] OLED SSD1306 tidak terdeteksi; lanjut tanpa layar OLED.");
  }
  oledShowMessage("HealthGuard IoT", "Inisialisasi", "Sistem...");

  // Turunkan keypair Ed25519 perangkat dari 32-byte seed
  ed25519_keypair_from_seed(deviceEdPublicKey, deviceEdSecretKey, DEVICE_ED25519_SEED);
  Serial.println("=== HealthGuard ESP32 Security: Ascon-AEAD128 (NIST SP 800-232) + Ed25519 (RFC 8032) ===");
  printHexBytes("[i] Device Ed25519 Public Key: ", deviceEdPublicKey, 32);
#if USE_REAL_SPO2
  Serial.println("[i] Mode Sensor: Dual-Core FIFO + Median/Outlier BPM + Real Red/IR AC-DC SpO2");
#else
  Serial.println("[i] Mode Sensor: Dual-Core FIFO + Median/Outlier BPM + Fallback SpO2 (98%)");
#endif

  sensorReady = sensor.begin(Wire, I2C_SPEED_FAST);
  if (sensorReady) {
    // 200 Hz / 4 sampleAverage = 50 Hz efektif, mode Red+IR, 18-bit ADC
    sensor.setup(0x1F, 4, 2, 200, 411, 4096);
#if USE_REAL_SPO2
    // Amplitudo LED Red & IR seimbang (0x1F) agar rasio AC/DC SpO2 akurat
    sensor.setPulseAmplitudeRed(0x1F);
#else
    sensor.setPulseAmplitudeRed(0x0A);
#endif
    sensor.setPulseAmplitudeIR(0x1F);
    sensor.setPulseAmplitudeGreen(0);
    sensor.clearFIFO();
    Serial.println("MAX30102 detected");

    // Jalankan pembacaan sensor di Core 0 (terpisah dari loopTask + Ed25519 di Core 1)
    xTaskCreatePinnedToCore(
      sensorTask,
      "SensorTask",
      4096,
      NULL,
      2,
      &sensorTaskHandle,
      0
    );
  } else {
    Serial.println("MAX30102 not detected; check wiring/library");
  }

  connectWiFi();
  mqtt.setServer(MQTT_HOST, MQTT_PORT);
  mqtt.setCallback(mqttCallback);
  mqtt.setBufferSize(2048); // Diperbesar dari 512 -> 2048 untuk amplop terenkripsi + tanda tangan Ed25519
  Serial.println("Ready: waiting for an authenticated Ascon+Ed25519 session over MQTT.");
}

void loop() {
  if (WiFi.status() != WL_CONNECTED) connectWiFi();
  if (!mqtt.connected()) connectMQTT();
  mqtt.loop();

  if (measurementAuthorized) {
    if (millis() - sessionStartMs >= sessionDurationMs) {
      setMeasurementState(false, true);
      int finalAvgBpm = (sessionHrSampleCount > 0) ? (int)(sessionBpmSum / sessionHrSampleCount) : 0;
      int finalAvgSpo2 = (sessionSpo2SampleCount > 0) ? (int)(sessionSpo2Sum / sessionSpo2SampleCount) : 0;
      const char* statusLabel = getHealthStatusLabel(finalAvgBpm, finalAvgSpo2);

      if (sessionHrSampleCount > 0 || sessionSpo2SampleCount > 0) {
        unsigned int totalSamples = (sessionHrSampleCount > sessionSpo2SampleCount)
          ? sessionHrSampleCount
          : sessionSpo2SampleCount;
        Serial.printf("Durasi selesai! Rata-rata selama sesi (%u sampel): BPM = %d | SpO2 = %d%% | Status = %s\n",
                      totalSamples, finalAvgBpm, finalAvgSpo2, statusLabel);
      } else {
        Serial.println("Durasi pengukuran selesai (belum ada sampel valid). Sensor kembali ke mode standby.");
      }

      // Tampilkan hasil akhir BPM & Status di layar OLED (bertahan hingga sesi baru dimulai)
      oledShowResult(finalAvgBpm, finalAvgSpo2, statusLabel);
      showingFinalResult = true;

      publishStatus("completed", "Timed measurement finished; standby mode");
      resetSessionAccumulator();
    } else {
      syncFingerStatusAndLog();
      publishVitals();
      updateActiveSessionOled(false);
    }
  }

  delay(5);
}
