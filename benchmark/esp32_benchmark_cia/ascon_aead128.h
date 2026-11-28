/**
 * Ascon-AEAD128 (NIST SP 800-232) - Header-only C/C++ Implementation for ESP32
 * Compatible bit-for-bit with dashboard/crypto/ascon.js
 *
 * Parameters:
 *   - Key:   16 bytes (128-bit)
 *   - Nonce: 16 bytes (128-bit)
 *   - Tag:   16 bytes (128-bit)
 *   - Rate:  16 bytes (128-bit)
 *   - IV:    0x00001000808c0001ULL (little-endian)
 */

#ifndef HEALTHGUARD_ASCON_AEAD128_H
#define HEALTHGUARD_ASCON_AEAD128_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ASCON_AEAD128_KEY_BYTES   16
#define ASCON_AEAD128_NONCE_BYTES 16
#define ASCON_AEAD128_TAG_BYTES   16
#define ASCON_AEAD128_IV          0x00001000808c0001ULL
#define ASCON_DOMAIN_SEP_BIT      0x8000000000000000ULL

static inline uint64_t ascon_rotr64(uint64_t x, int n) {
  return (x >> n) | (x << (64 - n));
}

static inline uint64_t ascon_load64_le(const uint8_t* src) {
  uint64_t x = 0;
  for (int i = 0; i < 8; i++) {
    x |= ((uint64_t)src[i]) << (8 * i);
  }
  return x;
}

static inline uint64_t ascon_load_bytes_le(const uint8_t* src, size_t len) {
  uint64_t x = 0;
  for (size_t i = 0; i < len; i++) {
    x |= ((uint64_t)src[i]) << (8 * i);
  }
  return x;
}

static inline void ascon_store64_le(uint8_t* dst, uint64_t x) {
  for (int i = 0; i < 8; i++) {
    dst[i] = (uint8_t)((x >> (8 * i)) & 0xffU);
  }
}

static inline void ascon_store_bytes_le(uint8_t* dst, uint64_t x, size_t len) {
  for (size_t i = 0; i < len; i++) {
    dst[i] = (uint8_t)((x >> (8 * i)) & 0xffU);
  }
}

static inline uint64_t ascon_clear_low_bytes_mask(size_t len) {
  if (len == 0) return ~0ULL;
  if (len >= 8) return 0ULL;
  return (~0ULL) << (8 * len);
}

static inline void ascon_permute(uint64_t s[5], int rounds) {
  static const uint64_t RC[12] = {
    0xf0ULL, 0xe1ULL, 0xd2ULL, 0xc3ULL, 0xb4ULL, 0xa5ULL,
    0x96ULL, 0x87ULL, 0x78ULL, 0x69ULL, 0x5aULL, 0x4bULL
  };

  for (int r = 12 - rounds; r < 12; r++) {
    // 1. Constant addition layer (p_C)
    s[2] ^= RC[r];

    // 2. Substitution layer (p_S)
    s[0] ^= s[4];
    s[4] ^= s[3];
    s[2] ^= s[1];

    uint64_t t0 = (~s[0]) & s[1];
    uint64_t t1 = (~s[1]) & s[2];
    uint64_t t2 = (~s[2]) & s[3];
    uint64_t t3 = (~s[3]) & s[4];
    uint64_t t4 = (~s[4]) & s[0];

    s[0] ^= t1;
    s[1] ^= t2;
    s[2] ^= t3;
    s[3] ^= t4;
    s[4] ^= t0;

    s[1] ^= s[0];
    s[0] ^= s[4];
    s[3] ^= s[2];
    s[2] = ~s[2];

    // 3. Linear diffusion layer (p_L)
    s[0] ^= ascon_rotr64(s[0], 19) ^ ascon_rotr64(s[0], 28);
    s[1] ^= ascon_rotr64(s[1], 61) ^ ascon_rotr64(s[1], 39);
    s[2] ^= ascon_rotr64(s[2], 1)  ^ ascon_rotr64(s[2], 6);
    s[3] ^= ascon_rotr64(s[3], 10) ^ ascon_rotr64(s[3], 17);
    s[4] ^= ascon_rotr64(s[4], 7)  ^ ascon_rotr64(s[4], 41);
  }
}

static inline void ascon_absorb_ad(uint64_t s[5], const uint8_t* ad, size_t ad_len) {
  if (ad_len > 0 && ad != NULL) {
    size_t i = 0;
    while (i + 16 <= ad_len) {
      s[0] ^= ascon_load64_le(ad + i);
      s[1] ^= ascon_load64_le(ad + i + 8);
      ascon_permute(s, 8);
      i += 16;
    }
    size_t rem = ad_len - i;
    if (rem >= 8) {
      s[0] ^= ascon_load64_le(ad + i);
      size_t rem2 = rem - 8;
      s[1] ^= ascon_load_bytes_le(ad + i + 8, rem2) ^ (0x01ULL << (8 * rem2));
    } else {
      s[0] ^= ascon_load_bytes_le(ad + i, rem) ^ (0x01ULL << (8 * rem));
    }
    ascon_permute(s, 8);
  }
  s[4] ^= ASCON_DOMAIN_SEP_BIT;
}

static inline void ascon_aead128_encrypt(
  const uint8_t key[16],
  const uint8_t nonce[16],
  const uint8_t* ad, size_t ad_len,
  const uint8_t* pt, size_t pt_len,
  uint8_t* ct,
  uint8_t tag[16]
) {
  uint64_t k0 = ascon_load64_le(key);
  uint64_t k1 = ascon_load64_le(key + 8);
  uint64_t n0 = ascon_load64_le(nonce);
  uint64_t n1 = ascon_load64_le(nonce + 8);

  uint64_t s[5] = { ASCON_AEAD128_IV, k0, k1, n0, n1 };
  ascon_permute(s, 12);
  s[3] ^= k0;
  s[4] ^= k1;

  ascon_absorb_ad(s, ad, ad_len);

  size_t i = 0;
  while (i + 16 <= pt_len) {
    s[0] ^= ascon_load64_le(pt + i);
    s[1] ^= ascon_load64_le(pt + i + 8);
    ascon_store64_le(ct + i, s[0]);
    ascon_store64_le(ct + i + 8, s[1]);
    ascon_permute(s, 8);
    i += 16;
  }

  size_t rem = pt_len - i;
  if (rem >= 8) {
    s[0] ^= ascon_load64_le(pt + i);
    ascon_store64_le(ct + i, s[0]);
    size_t rem2 = rem - 8;
    s[1] ^= ascon_load_bytes_le(pt + i + 8, rem2);
    ascon_store_bytes_le(ct + i + 8, s[1], rem2);
    s[1] ^= 0x01ULL << (8 * rem2);
  } else {
    if (rem > 0) {
      s[0] ^= ascon_load_bytes_le(pt + i, rem);
      ascon_store_bytes_le(ct + i, s[0], rem);
    }
    s[0] ^= 0x01ULL << (8 * rem);
  }

  s[2] ^= k0;
  s[3] ^= k1;
  ascon_permute(s, 12);
  s[3] ^= k0;
  s[4] ^= k1;

  ascon_store64_le(tag, s[3]);
  ascon_store64_le(tag + 8, s[4]);
}

/**
 * Returns 0 on success (valid tag), -1 on authentication failure.
 */
static inline int ascon_aead128_decrypt(
  const uint8_t key[16],
  const uint8_t nonce[16],
  const uint8_t* ad, size_t ad_len,
  const uint8_t* ct, size_t ct_len,
  const uint8_t tag[16],
  uint8_t* pt
) {
  uint64_t k0 = ascon_load64_le(key);
  uint64_t k1 = ascon_load64_le(key + 8);
  uint64_t n0 = ascon_load64_le(nonce);
  uint64_t n1 = ascon_load64_le(nonce + 8);

  uint64_t s[5] = { ASCON_AEAD128_IV, k0, k1, n0, n1 };
  ascon_permute(s, 12);
  s[3] ^= k0;
  s[4] ^= k1;

  ascon_absorb_ad(s, ad, ad_len);

  size_t i = 0;
  while (i + 16 <= ct_len) {
    uint64_t c0 = ascon_load64_le(ct + i);
    uint64_t c1 = ascon_load64_le(ct + i + 8);
    ascon_store64_le(pt + i, s[0] ^ c0);
    ascon_store64_le(pt + i + 8, s[1] ^ c1);
    s[0] = c0;
    s[1] = c1;
    ascon_permute(s, 8);
    i += 16;
  }

  size_t rem = ct_len - i;
  if (rem >= 8) {
    uint64_t c0 = ascon_load64_le(ct + i);
    ascon_store64_le(pt + i, s[0] ^ c0);
    s[0] = c0;

    size_t rem2 = rem - 8;
    uint64_t c1 = ascon_load_bytes_le(ct + i + 8, rem2);
    ascon_store_bytes_le(pt + i + 8, s[1] ^ c1, rem2);
    s[1] = (s[1] & ascon_clear_low_bytes_mask(rem2)) | c1;
    s[1] ^= 0x01ULL << (8 * rem2);
  } else {
    if (rem > 0) {
      uint64_t c0 = ascon_load_bytes_le(ct + i, rem);
      ascon_store_bytes_le(pt + i, s[0] ^ c0, rem);
      s[0] = (s[0] & ascon_clear_low_bytes_mask(rem)) | c0;
    }
    s[0] ^= 0x01ULL << (8 * rem);
  }

  s[2] ^= k0;
  s[3] ^= k1;
  ascon_permute(s, 12);
  s[3] ^= k0;
  s[4] ^= k1;

  uint8_t expected_tag[16];
  ascon_store64_le(expected_tag, s[3]);
  ascon_store64_le(expected_tag + 8, s[4]);

  // Constant-time tag verification
  uint8_t diff = 0;
  for (int b = 0; b < 16; b++) {
    diff |= (uint8_t)(expected_tag[b] ^ tag[b]);
  }
  if (diff != 0) {
    if (pt != NULL && ct_len > 0) {
      memset(pt, 0, ct_len);
    }
    return -1;
  }
  return 0;
}

#ifdef __cplusplus
}
#endif

#endif // HEALTHGUARD_ASCON_AEAD128_H
