/**
 * HealthGuard IoT - Secure MQTT Envelope Layer for ESP32
 * Menggabungkan Ascon-AEAD128 (NIST SP 800-232) dan Ed25519 (RFC 8032)
 * dengan format amplop Encrypt-then-Sign yang 100% kompatibel dengan
 * dashboard/crypto/secureEnvelope.js.
 */

#ifndef HEALTHGUARD_CRYPTO_ENVELOPE_H
#define HEALTHGUARD_CRYPTO_ENVELOPE_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include "ascon_aead128.h"
#include "ed25519_ref.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ==================== Compact Base64 Codec ==================== */

static inline size_t hg_base64_encode(const uint8_t* src, size_t len, char* dst, size_t dst_cap) {
  static const char TBL[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t needed = 4 * ((len + 2) / 3) + 1;
  if (dst_cap < needed) return 0;

  size_t o = 0;
  size_t i = 0;
  while (i + 3 <= len) {
    uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1] << 8) | (uint32_t)src[i + 2];
    dst[o++] = TBL[(v >> 18) & 0x3f];
    dst[o++] = TBL[(v >> 12) & 0x3f];
    dst[o++] = TBL[(v >> 6) & 0x3f];
    dst[o++] = TBL[v & 0x3f];
    i += 3;
  }
  if (i < len) {
    uint32_t v = ((uint32_t)src[i] << 16);
    if (i + 1 < len) v |= ((uint32_t)src[i + 1] << 8);
    dst[o++] = TBL[(v >> 18) & 0x3f];
    dst[o++] = TBL[(v >> 12) & 0x3f];
    dst[o++] = (i + 1 < len) ? TBL[(v >> 6) & 0x3f] : '=';
    dst[o++] = '=';
  }
  dst[o] = '\0';
  return o;
}

static inline int hg_b64_val(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

/**
 * Decode Base64 string into binary buffer.
 * Returns decoded byte count, or -1 on invalid input / insufficient capacity.
 */
static inline int hg_base64_decode(const char* src, uint8_t* dst, size_t dst_cap) {
  if (!src || !dst) return -1;
  size_t len = strlen(src);
  if (len % 4 != 0) return -1;
  if (len == 0) return 0;

  size_t out_len = (len / 4) * 3;
  if (src[len - 1] == '=') out_len--;
  if (src[len - 2] == '=') out_len--;
  if (out_len > dst_cap) return -1;

  size_t o = 0;
  for (size_t i = 0; i < len; i += 4) {
    int v0 = hg_b64_val(src[i]);
    int v1 = hg_b64_val(src[i + 1]);
    int v2 = (src[i + 2] == '=') ? 0 : hg_b64_val(src[i + 2]);
    int v3 = (src[i + 3] == '=') ? 0 : hg_b64_val(src[i + 3]);
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) return -1;

    uint32_t triple = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) | ((uint32_t)v2 << 6) | (uint32_t)v3;
    if (o < out_len) dst[o++] = (uint8_t)((triple >> 16) & 0xff);
    if (o < out_len) dst[o++] = (uint8_t)((triple >> 8) & 0xff);
    if (o < out_len) dst[o++] = (uint8_t)(triple & 0xff);
  }
  return (int)out_len;
}

/* ==================== Encrypt-then-Sign Envelope Helpers ==================== */

/**
 * Build Associated Data: "HG-v1|<topic>|<device_id>|<seq>"
 */
static inline int hg_build_ad(char* out, size_t cap, const char* topic, const char* device_id, uint32_t seq) {
  int n = snprintf(out, cap, "HG-v1|%s|%s|%lu", topic, device_id, (unsigned long)seq);
  if (n < 0 || (size_t)n >= cap) return -1;
  return n;
}

/**
 * Encrypt plaintext JSON with Ascon-AEAD128 and sign transcript with Ed25519.
 * Writes complete JSON envelope into `out_json`.
 * Returns length of output JSON string, or -1 on error.
 */
static inline int hg_wrap_envelope(
  const char* topic,
  const char* device_id,
  uint32_t seq,
  const uint8_t ascon_key[16],
  const uint8_t nonce[16],
  const uint8_t sender_sk[64],
  const char* plaintext_json,
  char* out_json,
  size_t out_cap
) {
  if (!topic || !device_id || !plaintext_json || !out_json) return -1;
  size_t pt_len = strlen(plaintext_json);
  if (pt_len > 640) return -1;

  char ad[128];
  int ad_len = hg_build_ad(ad, sizeof(ad), topic, device_id, seq);
  if (ad_len < 0) return -1;

  uint8_t ct[640];
  uint8_t tag[16];
  ascon_aead128_encrypt(
    ascon_key,
    nonce,
    (const uint8_t*)ad, (size_t)ad_len,
    (const uint8_t*)plaintext_json, pt_len,
    ct,
    tag
  );

  // Build Ed25519 transcript = AD || nonce || ct || tag
  uint8_t transcript[128 + 16 + 640 + 16];
  size_t t_off = 0;
  memcpy(transcript + t_off, ad, (size_t)ad_len); t_off += (size_t)ad_len;
  memcpy(transcript + t_off, nonce, 16);           t_off += 16;
  memcpy(transcript + t_off, ct, pt_len);          t_off += pt_len;
  memcpy(transcript + t_off, tag, 16);             t_off += 16;

  uint8_t sig[64];
  ed25519_sign(sig, transcript, t_off, sender_sk);

  char nonce_b64[32];
  char ct_b64[900];
  char tag_b64[32];
  char sig_b64[96];

  if (hg_base64_encode(nonce, 16, nonce_b64, sizeof(nonce_b64)) == 0) return -1;
  if (hg_base64_encode(ct, pt_len, ct_b64, sizeof(ct_b64)) == 0 && pt_len > 0) return -1;
  if (pt_len == 0) ct_b64[0] = '\0';
  if (hg_base64_encode(tag, 16, tag_b64, sizeof(tag_b64)) == 0) return -1;
  if (hg_base64_encode(sig, 64, sig_b64, sizeof(sig_b64)) == 0) return -1;

  int written = snprintf(
    out_json, out_cap,
    "{\"v\":1,\"alg\":\"ASCON-AEAD128\",\"sig_alg\":\"Ed25519\",\"device_id\":\"%s\",\"seq\":%lu,\"nonce\":\"%s\",\"ct\":\"%s\",\"tag\":\"%s\",\"sig\":\"%s\"}",
    device_id,
    (unsigned long)seq,
    nonce_b64,
    ct_b64,
    tag_b64,
    sig_b64
  );
  if (written < 0 || (size_t)written >= out_cap) return -1;
  return written;
}

/**
 * Verify Ed25519 signature and decrypt Ascon-AEAD128 ciphertext from parsed envelope fields.
 * Returns plaintext length (>= 0) on success, or negative error code:
 *   -1: invalid base64 / sizes
 *   -2: Ed25519 signature verification failed
 *   -3: Ascon-AEAD128 authentication tag verification failed
 */
static inline int hg_unwrap_envelope_fields(
  const char* topic,
  const char* device_id,
  uint32_t seq,
  const char* nonce_b64,
  const char* ct_b64,
  const char* tag_b64,
  const char* sig_b64,
  const uint8_t ascon_key[16],
  const uint8_t sender_pk[32],
  char* out_plaintext,
  size_t out_cap
) {
  if (!topic || !device_id || !nonce_b64 || !ct_b64 || !tag_b64 || !sig_b64 || !out_plaintext) {
    return -1;
  }

  uint8_t nonce[16];
  uint8_t tag[16];
  uint8_t sig[64];
  uint8_t ct[640];

  if (hg_base64_decode(nonce_b64, nonce, sizeof(nonce)) != 16) return -1;
  if (hg_base64_decode(tag_b64, tag, sizeof(tag)) != 16) return -1;
  if (hg_base64_decode(sig_b64, sig, sizeof(sig)) != 64) return -1;
  int ct_len = hg_base64_decode(ct_b64, ct, sizeof(ct));
  if (ct_len < 0 || (size_t)ct_len + 1 > out_cap) return -1;

  char ad[128];
  int ad_len = hg_build_ad(ad, sizeof(ad), topic, device_id, seq);
  if (ad_len < 0) return -1;

  // 1. Verify Ed25519 signature FIRST (Encrypt-then-Sign)
  uint8_t transcript[128 + 16 + 640 + 16];
  size_t t_off = 0;
  memcpy(transcript + t_off, ad, (size_t)ad_len); t_off += (size_t)ad_len;
  memcpy(transcript + t_off, nonce, 16);           t_off += 16;
  if (ct_len > 0) {
    memcpy(transcript + t_off, ct, (size_t)ct_len);
    t_off += (size_t)ct_len;
  }
  memcpy(transcript + t_off, tag, 16);             t_off += 16;

  if (ed25519_verify(sig, transcript, t_off, sender_pk) != 0) {
    return -2;
  }

  // 2. Decrypt & verify Ascon-AEAD128 tag
  if (ascon_aead128_decrypt(
        ascon_key,
        nonce,
        (const uint8_t*)ad, (size_t)ad_len,
        ct, (size_t)ct_len,
        tag,
        (uint8_t*)out_plaintext
      ) != 0) {
    return -3;
  }

  out_plaintext[ct_len] = '\0';
  return ct_len;
}

#ifdef __cplusplus
}
#endif

#endif // HEALTHGUARD_CRYPTO_ENVELOPE_H
