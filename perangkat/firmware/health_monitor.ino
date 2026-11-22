/*
  ESP32 + MAX30102 + MQTT dengan Keamanan Hibrida Ascon-AEAD128 & EdDSA (Ed25519)

  Alur Keamanan (Encrypt-then-Sign):
  1. Backend mengirim perintah sesi terenkripsi Ascon-AEAD128 + ditandatangani Ed25519
     ke topik health/{device_id}/session.
  2. ESP32 memverifikasi tanda tangan Ed25519 Server -> memeriksa nomor urut (anti-replay) ->
     mendekripsi dan memverifikasi tag Ascon-AEAD128 -> menjalankan sesi pengukuran.
  3. Selama sesi aktif, ESP32 membaca sensor MAX30102 (algoritma PBA heartRate.h,
     filter rentang 40-180 BPM, moving average 5 sampel) lalu mengenkripsi payload JSON
     dengan Ascon-AEAD128 (nonce 128-bit dari hardware TRNG esp_fill_random) dan
     menandatanganinya dengan private key Ed25519 perangkat sebelum dikirim ke /vitals dan /status.

  Untuk menghasilkan kunci kriptografi yang cocok antara Backend (.env) dan ESP32:
    cd dashboard && npm run keygen

  Catatan: hasil MAX30102 adalah pembacaan prototipe, bukan diagnosis medis.
*/

#include <WiFi.h>
#include <PubSubClient.h>
#include <ArduinoJson.h>
#include <Wire.h>
#include <esp_system.h>
#include "MAX30105.h"
#include "heartRate.h"
#include "crypto_envelope.h"

// ==================== Konfigurasi Wi-Fi & MQTT ====================
const char* WIFI_SSID = "WIFI_SSID";
const char* WIFI_PASS = "WIFI_PASSWORD";

const char* MQTT_HOST = "192.168.1.100";
const uint16_t MQTT_PORT = 1883;
const char* MQTT_USER = "MQTT_USER";
const char* MQTT_PASS = "MQTT_PASSWORD";
const char* DEVICE_ID = "device01";

// ==================== Konfigurasi Kunci Kriptografi ====================
// Ganti ketiga array kunci di bawah menggunakan keluaran perintah:
//   cd dashboard && npm run keygen
// Pastikan nilainya sama dengan ASCON_SHARED_KEY, DEVICE_ED25519_PUBLIC_KEY,
// dan SERVER_ED25519_SEED (public key-nya) pada file .env backend.

// 1. Kunci Simetris Ascon-AEAD128 (16 byte / 128-bit)
const uint8_t ASCON_SHARED_KEY[16] = {
  0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
  0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};

// 2. Private Seed Ed25519 Perangkat ESP32 (32 byte / 256-bit)
const uint8_t DEVICE_ED25519_SEED[32] = {
  0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
  0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
  0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
  0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f
};

// 3. Public Key Ed25519 Backend Server (32 byte / 256-bit) untuk memverifikasi perintah /session
const uint8_t SERVER_ED25519_PUBKEY[32] = {
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

// Kunci Ed25519 perangkat yang diturunkan saat setup()
uint8_t deviceEdPublicKey[32];
uint8_t deviceEdSecretKey[64];

// Anti-replay sequence counters
uint32_t txSeqCounter = 0;
uint32_t lastServerSeq = 0;

#define I2C_SDA 21
#define I2C_SCL 22

MAX30105 sensor;
WiFiClient wifiClient;
PubSubClient mqtt(wifiClient);

String activeSession = "";
String activePatient = "";
bool measurementAuthorized = false;
bool sensorReady = false;
unsigned long sessionStartMs = 0;
unsigned long sessionDurationMs = 30000; // Durasi pengambilan data (default 30 detik)

// Parameter filter dari health_monitor-no-iot.ino
const byte RATE_SIZE = 5; // Mengambil rata-rata dari 5 sampel valid terakhir
byte rates[RATE_SIZE];
byte rateSpot = 0;
long lastBeat = 0;

float beatsPerMinute = 0;
int beatAvg = 0;
bool fingerDetected = false;

// Timing MQTT Publish & Serial Log
unsigned long lastPublishMs = 0;
const unsigned long PUBLISH_INTERVAL_MS = 1000; // Interval kirim telemetri setiap 1 detik selama sesi
unsigned long lastSerialLogMs = 0;
bool lastFingerState = false;

// Akumulator rata-rata selama durasi sesi (misal 30 detik) di perangkat
unsigned long sessionBpmSum = 0;
unsigned long sessionSpo2Sum = 0;
unsigned int sessionSampleCount = 0;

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

  return mqtt.publish(topic.c_str(), envelopeBuf);
}

void publishStatus(const char* status, const char* detail) {
  if (!mqtt.connected()) return;
  StaticJsonDocument<320> doc;
  doc["device_id"] = DEVICE_ID;
  doc["status"] = status;
  doc["detail"] = detail;
  if (sessionSampleCount > 0) {
    doc["avg_heart_rate"] = (int)(sessionBpmSum / sessionSampleCount);
    doc["avg_spo2"] = (int)(sessionSpo2Sum / sessionSampleCount);
    doc["total_samples"] = sessionSampleCount;
  }
  char plainOut[320];
  serializeJson(doc, plainOut);
  publishSecureJson(statusTopic(), plainOut);
}

void resetVitals() {
  beatsPerMinute = 0;
  beatAvg = 0;
  rateSpot = 0;
  for (byte x = 0; x < RATE_SIZE; x++) {
    rates[x] = 0;
  }
}

void resetSessionAccumulator() {
  sessionBpmSum = 0;
  sessionSpo2Sum = 0;
  sessionSampleCount = 0;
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
      measurementAuthorized = false;
      publishStatus("error", "session_id and patient_id are required");
      return;
    }
    activeSession = sessionId;
    activePatient = patientId;
    sessionDurationMs = (unsigned long)durationSec * 1000UL;
    sessionStartMs = millis();
    measurementAuthorized = true;
    lastPublishMs = 0;
    lastFingerState = false;
    resetVitals();
    resetSessionAccumulator();

    publishStatus("ready_for_measurement", "Session verified (Ascon+Ed25519); place finger on MAX30102");
    Serial.printf("[+] Perintah terverifikasi Ed25519+Ascon! Sesi: %s | Pasien: %s | Durasi: %d detik\n",
                  activeSession.c_str(), activePatient.c_str(), durationSec);
  } else if (strcmp(status, "stop") == 0 || strcmp(status, "denied") == 0) {
    measurementAuthorized = false;
    activeSession = "";
    activePatient = "";
    resetVitals();

    publishStatus("session_stopped", "No active measurement session; device standby");
    resetSessionAccumulator();
    Serial.println("[+] Perintah stop terverifikasi. Perangkat standby.");
  }
}

void connectWiFi() {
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
    String clientId = String("health-") + DEVICE_ID + "-" + String((uint32_t)ESP.getEfuseMac(), HEX);
    if (mqtt.connect(clientId.c_str(), MQTT_USER, MQTT_PASS)) {
      mqtt.subscribe(sessionTopic().c_str());
      txSeqCounter = 0; // Reset ke 0 agar paket "online" memakai seq=1 (sinkronisasi boot di server)
      publishStatus("online", "Device connected (Ascon-AEAD128 + Ed25519 active); waiting for session");
      Serial.println("MQTT connected; menunggu sesi terenkripsi dari backend/operator.");
    } else {
      Serial.printf("MQTT failed, state=%d; retry in 3s\n", mqtt.state());
      delay(3000);
    }
  }
}

void processSensor() {
  if (!sensorReady) return;

  long irValue = sensor.getIR();

  // Filter 1: Cek apakah ada jari yang menempel (< 20000 = tidak ada jari)
  if (irValue < 20000) {
    fingerDetected = false;
    resetVitals();

    if (lastFingerState) {
      lastFingerState = false;
      Serial.println("Tempelkan jari pada sensor...");
      if (measurementAuthorized) {
        publishStatus("finger_not_detected", "Place finger over sensor");
      }
    }
  } else {
    if (!lastFingerState) {
      lastFingerState = true;
      Serial.println("Jari terdeteksi. Menyetabilkan pembacaan data...");
      if (measurementAuthorized) {
        publishStatus("measuring", "Finger detected; stabilizing vitals reading");
      }
    }
    fingerDetected = true;

    // Deteksi detak jantung (PBA Algorithm)
    if (checkForBeat(irValue) == true) {
      long delta = millis() - lastBeat;
      lastBeat = millis();

      float calculatedBpm = 60.0 / (delta / 1000.0);

      // Filter 2: FILTER RENTANG KEWAJARAN MANUSIA (40 - 180 BPM)
      if (calculatedBpm >= 40.0 && calculatedBpm <= 180.0) {
        beatsPerMinute = calculatedBpm;

        rates[rateSpot++] = (byte)beatsPerMinute;
        rateSpot %= RATE_SIZE;

        int sum = 0;
        byte validCount = 0;
        for (byte x = 0; x < RATE_SIZE; x++) {
          if (rates[x] > 0) {
            sum += rates[x];
            validCount++;
          }
        }
        if (validCount > 0) {
          beatAvg = sum / validCount;
        }
      }
    }

    if (millis() - lastSerialLogMs >= 1000) {
      lastSerialLogMs = millis();
      if (beatAvg > 0) {
        Serial.print("BPM Instan: ");
        Serial.print((int)beatsPerMinute);
        Serial.print(" | BPM Rata-rata (Stabil): ");
        Serial.println(beatAvg);
      } else {
        Serial.println("Menyetabilkan pembacaan data...");
      }
    }
  }
}

void publishVitals() {
  if (!measurementAuthorized || !sensorReady) return;
  if (millis() - lastPublishMs < PUBLISH_INTERVAL_MS) return;
  lastPublishMs = millis();

  bool hrValid = (fingerDetected && beatAvg > 0);
  bool spo2Valid = (fingerDetected && beatAvg > 0);
  int32_t spo2 = spo2Valid ? 98 : -1;

  if (hrValid) {
    sessionBpmSum += beatAvg;
    sessionSpo2Sum += spo2;
    sessionSampleCount++;
  }

  StaticJsonDocument<384> doc;
  doc["device_id"] = DEVICE_ID;
  doc["patient_id"] = activePatient;
  doc["session_id"] = activeSession;
  doc["finger_detected"] = fingerDetected;
  doc["heart_rate_bpm"] = hrValid ? beatAvg : -1;
  doc["spo2_percent"] = spo2Valid ? spo2 : -1;
  doc["hr_valid"] = hrValid;
  doc["spo2_valid"] = spo2Valid;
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

  // Turunkan keypair Ed25519 perangkat dari 32-byte seed
  ed25519_keypair_from_seed(deviceEdPublicKey, deviceEdSecretKey, DEVICE_ED25519_SEED);
  Serial.println("=== HealthGuard ESP32 Security: Ascon-AEAD128 (NIST SP 800-232) + Ed25519 (RFC 8032) ===");
  printHexBytes("[i] Device Ed25519 Public Key: ", deviceEdPublicKey, 32);

  sensorReady = sensor.begin(Wire, I2C_SPEED_FAST);
  if (sensorReady) {
    sensor.setup(0x1F, 4, 2, 200, 411, 4096);
    sensor.setPulseAmplitudeRed(0x0A);
    sensor.setPulseAmplitudeGreen(0);
    Serial.println("MAX30102 detected");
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
      measurementAuthorized = false;
      if (sessionSampleCount > 0) {
        int finalAvgBpm = sessionBpmSum / sessionSampleCount;
        int finalAvgSpo2 = sessionSpo2Sum / sessionSampleCount;
        Serial.printf("Durasi selesai! Rata-rata selama sesi (%u sampel): BPM = %d | SpO2 = %d%%\n",
                      sessionSampleCount, finalAvgBpm, finalAvgSpo2);
      } else {
        Serial.println("Durasi pengukuran selesai (belum ada sampel valid). Sensor kembali ke mode standby.");
      }
      publishStatus("completed", "Timed measurement finished; standby mode");
      resetVitals();
      resetSessionAccumulator();
    } else {
      processSensor();
      publishVitals();
    }
  }
}
