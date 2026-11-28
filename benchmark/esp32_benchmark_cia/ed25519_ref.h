/**
 * EdDSA (Ed25519 - RFC 8032) - Self-Contained Header-Only C/C++ Implementation
 * Derived from public-domain TweetNaCl Ed25519 & SHA-512 arithmetic so ESP32
 * firmware requires zero third-party crypto libraries and interoperates
 * bit-for-bit with Node.js crypto (Ed25519) and RFC 8032 test vectors.
 *
 * API:
 *   - ed25519_keypair_from_seed(uint8_t pk[32], uint8_t sk[64], const uint8_t seed[32])
 *   - ed25519_sign(uint8_t sig[64], const uint8_t* msg, size_t msg_len, const uint8_t sk[64])
 *   - ed25519_verify(const uint8_t sig[64], const uint8_t* msg, size_t msg_len, const uint8_t pk[32]) -> 0 valid, -1 invalid
 */

#ifndef HEALTHGUARD_ED25519_REF_H
#define HEALTHGUARD_ED25519_REF_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ED25519_SEED_BYTES       32
#define ED25519_PUBLIC_KEY_BYTES 32
#define ED25519_SECRET_KEY_BYTES 64
#define ED25519_SIGNATURE_BYTES  64

typedef int64_t ed_gf[16];

static const ed_gf ed_gf0 = {0};
static const ed_gf ed_gf1 = {1};
static const ed_gf ed_D = {
  0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
  0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
static const ed_gf ed_D2 = {
  0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
  0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
static const ed_gf ed_X = {
  0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
  0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const ed_gf ed_Y = {
  0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
  0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};
static const ed_gf ed_I = {
  0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
  0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

/* ==================== SHA-512 (Streaming for low RAM on ESP32) ==================== */

typedef struct {
  uint64_t h[8];
  uint8_t buf[128];
  size_t buf_len;
  uint64_t total_len_lo;
  uint64_t total_len_hi;
} ed_sha512_ctx;

static inline uint64_t ed_rotr64(uint64_t x, int c) {
  return (x >> c) | (x << (64 - c));
}

static inline uint64_t ed_load64_be(const uint8_t* x) {
  uint64_t u = 0;
  for (int i = 0; i < 8; i++) {
    u = (u << 8) | (uint64_t)x[i];
  }
  return u;
}

static inline void ed_store64_be(uint8_t* x, uint64_t u) {
  for (int i = 7; i >= 0; i--) {
    x[i] = (uint8_t)(u & 0xffU);
    u >>= 8;
  }
}

static void ed_sha512_compress(uint64_t h[8], const uint8_t block[128]) {
  static const uint64_t K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
  };

  uint64_t w[80];
  for (int i = 0; i < 16; i++) {
    w[i] = ed_load64_be(block + i * 8);
  }
  for (int i = 16; i < 80; i++) {
    uint64_t s0 = ed_rotr64(w[i - 15], 1) ^ ed_rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
    uint64_t s1 = ed_rotr64(w[i - 2], 19) ^ ed_rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  uint64_t a = h[0], b = h[1], c = h[2], d = h[3];
  uint64_t e = h[4], f = h[5], g = h[6], hh = h[7];

  for (int i = 0; i < 80; i++) {
    uint64_t S1 = ed_rotr64(e, 14) ^ ed_rotr64(e, 18) ^ ed_rotr64(e, 41);
    uint64_t ch = (e & f) ^ ((~e) & g);
    uint64_t temp1 = hh + S1 + ch + K[i] + w[i];
    uint64_t S0 = ed_rotr64(a, 28) ^ ed_rotr64(a, 34) ^ ed_rotr64(a, 39);
    uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint64_t temp2 = S0 + maj;

    hh = g; g = f; f = e; e = d + temp1;
    d = c; c = b; b = a; a = temp1 + temp2;
  }

  h[0] += a; h[1] += b; h[2] += c; h[3] += d;
  h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

static inline void ed_sha512_init(ed_sha512_ctx* ctx) {
  ctx->h[0] = 0x6a09e667f3bcc908ULL;
  ctx->h[1] = 0xbb67ae8584caa73bULL;
  ctx->h[2] = 0x3c6ef372fe94f82bULL;
  ctx->h[3] = 0xa54ff53a5f1d36f1ULL;
  ctx->h[4] = 0x510e527fade682d1ULL;
  ctx->h[5] = 0x9b05688c2b3e6c1fULL;
  ctx->h[6] = 0x1f83d9abfb41bd6bULL;
  ctx->h[7] = 0x5be0cd19137e2179ULL;
  ctx->buf_len = 0;
  ctx->total_len_lo = 0;
  ctx->total_len_hi = 0;
}

static inline void ed_sha512_update(ed_sha512_ctx* ctx, const uint8_t* data, size_t len) {
  uint64_t prev = ctx->total_len_lo;
  ctx->total_len_lo += (uint64_t)len;
  if (ctx->total_len_lo < prev) ctx->total_len_hi++;

  size_t off = 0;
  if (ctx->buf_len > 0) {
    size_t need = 128 - ctx->buf_len;
    if (len < need) {
      memcpy(ctx->buf + ctx->buf_len, data, len);
      ctx->buf_len += len;
      return;
    }
    memcpy(ctx->buf + ctx->buf_len, data, need);
    ed_sha512_compress(ctx->h, ctx->buf);
    ctx->buf_len = 0;
    off += need;
  }

  while (off + 128 <= len) {
    ed_sha512_compress(ctx->h, data + off);
    off += 128;
  }
  if (off < len) {
    ctx->buf_len = len - off;
    memcpy(ctx->buf, data + off, ctx->buf_len);
  }
}

static inline void ed_sha512_final(ed_sha512_ctx* ctx, uint8_t out[64]) {
  uint64_t bits_hi = (ctx->total_len_hi << 3) | (ctx->total_len_lo >> 61);
  uint64_t bits_lo = ctx->total_len_lo << 3;

  ctx->buf[ctx->buf_len++] = 0x80;
  if (ctx->buf_len > 112) {
    memset(ctx->buf + ctx->buf_len, 0, 128 - ctx->buf_len);
    ed_sha512_compress(ctx->h, ctx->buf);
    ctx->buf_len = 0;
  }
  memset(ctx->buf + ctx->buf_len, 0, 112 - ctx->buf_len);
  ed_store64_be(ctx->buf + 112, bits_hi);
  ed_store64_be(ctx->buf + 120, bits_lo);
  ed_sha512_compress(ctx->h, ctx->buf);

  for (int i = 0; i < 8; i++) {
    ed_store64_be(out + i * 8, ctx->h[i]);
  }
}

/* ==================== Field GF(2^255 - 19) Arithmetic ==================== */

static inline void ed_set25519(ed_gf r, const ed_gf a) {
  for (int i = 0; i < 16; i++) r[i] = a[i];
}

static void ed_car25519(ed_gf o) {
  for (int i = 0; i < 16; i++) {
    o[i] += (1LL << 16);
    int64_t c = o[i] >> 16;
    o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
    o[i] -= c << 16;
  }
}

static void ed_sel25519(ed_gf p, ed_gf q, int b) {
  int64_t c = ~(int64_t)(b - 1);
  for (int i = 0; i < 16; i++) {
    int64_t t = c & (p[i] ^ q[i]);
    p[i] ^= t;
    q[i] ^= t;
  }
}

static void ed_pack25519(uint8_t o[32], const ed_gf n) {
  ed_gf t, m;
  for (int i = 0; i < 16; i++) t[i] = n[i];
  ed_car25519(t);
  ed_car25519(t);
  ed_car25519(t);
  for (int j = 0; j < 2; j++) {
    m[0] = t[0] - 0xffed;
    for (int i = 1; i < 15; i++) {
      m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
      m[i - 1] &= 0xffff;
    }
    m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
    int b = (int)((m[15] >> 16) & 1);
    m[14] &= 0xffff;
    ed_sel25519(t, m, 1 - b);
  }
  for (int i = 0; i < 16; i++) {
    o[2 * i]     = (uint8_t)(t[i] & 0xff);
    o[2 * i + 1] = (uint8_t)(t[i] >> 8);
  }
}

static int ed_neq25519(const ed_gf a, const ed_gf b) {
  uint8_t c[32], d[32];
  ed_pack25519(c, a);
  ed_pack25519(d, b);
  uint8_t diff = 0;
  for (int i = 0; i < 32; i++) diff |= (uint8_t)(c[i] ^ d[i]);
  return diff != 0 ? 1 : 0;
}

static uint8_t ed_par25519(const ed_gf a) {
  uint8_t d[32];
  ed_pack25519(d, a);
  return (uint8_t)(d[0] & 1);
}

static void ed_unpack25519(ed_gf o, const uint8_t n[32]) {
  for (int i = 0; i < 16; i++) {
    o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
  }
  o[15] &= 0x7fff;
}

static inline void ed_A(ed_gf o, const ed_gf a, const ed_gf b) {
  for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static inline void ed_Z(ed_gf o, const ed_gf a, const ed_gf b) {
  for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void ed_M(ed_gf o, const ed_gf a, const ed_gf b) {
  int64_t t[31];
  for (int i = 0; i < 31; i++) t[i] = 0;
  for (int i = 0; i < 16; i++) {
    for (int j = 0; j < 16; j++) {
      t[i + j] += a[i] * b[j];
    }
  }
  for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
  for (int i = 0; i < 16; i++) o[i] = t[i];
  ed_car25519(o);
  ed_car25519(o);
}

static inline void ed_S(ed_gf o, const ed_gf a) {
  ed_M(o, a, a);
}

static void ed_inv25519(ed_gf o, const ed_gf i) {
  ed_gf c;
  ed_set25519(c, i);
  for (int a = 253; a >= 0; a--) {
    ed_S(c, c);
    if (a != 2 && a != 4) ed_M(c, c, i);
  }
  ed_set25519(o, c);
}

static void ed_pow2523(ed_gf o, const ed_gf i) {
  ed_gf c;
  ed_set25519(c, i);
  for (int a = 250; a >= 0; a--) {
    ed_S(c, c);
    if (a != 1) ed_M(c, c, i);
  }
  ed_set25519(o, c);
}

/* ==================== Edwards25519 Group Operations ==================== */

static void ed_add(ed_gf p[4], ed_gf q[4]) {
  ed_gf a, b, c, d, t, e, f, g, h;
  ed_Z(a, p[1], p[0]);
  ed_Z(t, q[1], q[0]);
  ed_M(a, a, t);
  ed_A(b, p[0], p[1]);
  ed_A(t, q[0], q[1]);
  ed_M(b, b, t);
  ed_M(c, p[3], q[3]);
  ed_M(c, c, ed_D2);
  ed_M(d, p[2], q[2]);
  ed_A(d, d, d);
  ed_Z(e, b, a);
  ed_Z(f, d, c);
  ed_A(g, d, c);
  ed_A(h, b, a);

  ed_M(p[0], e, f);
  ed_M(p[1], h, g);
  ed_M(p[2], g, f);
  ed_M(p[3], e, h);
}

static void ed_cswap(ed_gf p[4], ed_gf q[4], uint8_t b) {
  for (int i = 0; i < 4; i++) {
    ed_sel25519(p[i], q[i], b);
  }
}

static void ed_pack_point(uint8_t r[32], ed_gf p[4]) {
  ed_gf tx, ty, zi;
  ed_inv25519(zi, p[2]);
  ed_M(tx, p[0], zi);
  ed_M(ty, p[1], zi);
  ed_pack25519(r, ty);
  r[31] ^= (uint8_t)(ed_par25519(tx) << 7);
}

static void ed_scalarmult(ed_gf p[4], ed_gf q[4], const uint8_t s[32]) {
  ed_set25519(p[0], ed_gf0);
  ed_set25519(p[1], ed_gf1);
  ed_set25519(p[2], ed_gf1);
  ed_set25519(p[3], ed_gf0);
  for (int i = 255; i >= 0; --i) {
    uint8_t b = (uint8_t)((s[i / 8] >> (i & 7)) & 1);
    ed_cswap(p, q, b);
    ed_add(q, p);
    ed_add(p, p);
    ed_cswap(p, q, b);
  }
}

static void ed_scalarbase(ed_gf p[4], const uint8_t s[32]) {
  ed_gf q[4];
  ed_set25519(q[0], ed_X);
  ed_set25519(q[1], ed_Y);
  ed_set25519(q[2], ed_gf1);
  ed_M(q[3], ed_X, ed_Y);
  ed_scalarmult(p, q, s);
}

static int ed_unpackneg(ed_gf r[4], const uint8_t p[32]) {
  ed_gf t, chk, num, den, den2, den4, den6;
  ed_set25519(r[2], ed_gf1);
  ed_unpack25519(r[1], p);
  ed_S(num, r[1]);
  ed_M(den, num, ed_D);
  ed_Z(num, num, r[2]);
  ed_A(den, r[2], den);

  ed_S(den2, den);
  ed_S(den4, den2);
  ed_M(den6, den4, den2);
  ed_M(t, den6, num);
  ed_M(t, t, den);

  ed_pow2523(t, t);
  ed_M(t, t, num);
  ed_M(t, t, den);
  ed_M(t, t, den);
  ed_M(r[0], t, den);

  ed_S(chk, r[0]);
  ed_M(chk, chk, den);
  if (ed_neq25519(chk, num)) ed_M(r[0], r[0], ed_I);

  ed_S(chk, r[0]);
  ed_M(chk, chk, den);
  if (ed_neq25519(chk, num)) return -1;

  if (ed_par25519(r[0]) == (p[31] >> 7)) ed_Z(r[0], ed_gf0, r[0]);

  ed_M(r[3], r[0], r[1]);
  return 0;
}

static const uint64_t ed_L[32] = {
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
  0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10
};

static void ed_modL(uint8_t r[32], int64_t x[64]) {
  for (int i = 63; i >= 32; --i) {
    int64_t carry = 0;
    int j;
    for (j = i - 32; j < i - 12; ++j) {
      x[j] += carry - 16 * x[i] * (int64_t)ed_L[j - (i - 32)];
      carry = (x[j] + 128) >> 8;
      x[j] -= carry << 8;
    }
    x[j] += carry;
    x[i] = 0;
  }
  int64_t carry = 0;
  for (int j = 0; j < 32; j++) {
    x[j] += carry - (x[31] >> 4) * (int64_t)ed_L[j];
    carry = x[j] >> 8;
    x[j] &= 255;
  }
  for (int j = 0; j < 32; j++) {
    x[j] -= carry * (int64_t)ed_L[j];
  }
  for (int i = 0; i < 32; i++) {
    x[i + 1] += x[i] >> 8;
    r[i] = (uint8_t)(x[i] & 255);
  }
}

static void ed_reduce(uint8_t r[64]) {
  int64_t x[64];
  for (int i = 0; i < 64; i++) x[i] = (int64_t)r[i];
  for (int i = 0; i < 64; i++) r[i] = 0;
  ed_modL(r, x);
}

/* ==================== Public RFC 8032 Ed25519 API ==================== */

static inline void ed25519_keypair_from_seed(
  uint8_t pk[32],
  uint8_t sk[64],
  const uint8_t seed[32]
) {
  uint8_t d[64];
  ed_sha512_ctx ctx;
  ed_sha512_init(&ctx);
  ed_sha512_update(&ctx, seed, 32);
  ed_sha512_final(&ctx, d);

  d[0]  &= 248;
  d[31] &= 127;
  d[31] |= 64;

  ed_gf p[4];
  ed_scalarbase(p, d);
  ed_pack_point(pk, p);

  memcpy(sk, seed, 32);
  memcpy(sk + 32, pk, 32);
}

static inline void ed25519_sign(
  uint8_t sig[64],
  const uint8_t* msg, size_t msg_len,
  const uint8_t sk[64]
) {
  uint8_t d[64], h[64], r[64];
  ed_sha512_ctx ctx;

  // d = SHA-512(seed)
  ed_sha512_init(&ctx);
  ed_sha512_update(&ctx, sk, 32);
  ed_sha512_final(&ctx, d);
  d[0]  &= 248;
  d[31] &= 127;
  d[31] |= 64;

  // r = SHA-512(d[32..63] || msg) mod L
  ed_sha512_init(&ctx);
  ed_sha512_update(&ctx, d + 32, 32);
  if (msg_len > 0 && msg != NULL) ed_sha512_update(&ctx, msg, msg_len);
  ed_sha512_final(&ctx, r);
  ed_reduce(r);

  // R = r * B
  ed_gf p[4];
  ed_scalarbase(p, r);
  ed_pack_point(sig, p);

  // h = SHA-512(R || pk || msg) mod L
  ed_sha512_init(&ctx);
  ed_sha512_update(&ctx, sig, 32);
  ed_sha512_update(&ctx, sk + 32, 32);
  if (msg_len > 0 && msg != NULL) ed_sha512_update(&ctx, msg, msg_len);
  ed_sha512_final(&ctx, h);
  ed_reduce(h);

  // S = (r + h * a) mod L
  int64_t x[64];
  for (int i = 0; i < 64; i++) x[i] = 0;
  for (int i = 0; i < 32; i++) x[i] = (int64_t)r[i];
  for (int i = 0; i < 32; i++) {
    for (int j = 0; j < 32; j++) {
      x[i + j] += (int64_t)h[i] * (int64_t)d[j];
    }
  }
  ed_modL(sig + 32, x);
}

/**
 * Verify RFC 8032 Ed25519 signature.
 * Returns 0 if valid, -1 if invalid.
 */
static inline int ed25519_verify(
  const uint8_t sig[64],
  const uint8_t* msg, size_t msg_len,
  const uint8_t pk[32]
) {
  // Reject non-canonical S >= L (RFC 8032 Section 5.1.7)
  // L = 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed
  for (int i = 31; i >= 0; i--) {
    if (sig[32 + i] < (uint8_t)ed_L[i]) break;
    if (sig[32 + i] > (uint8_t)ed_L[i]) return -1;
    if (i == 0) return -1; // S == L is also invalid
  }

  ed_gf p[4], q[4];
  if (ed_unpackneg(q, pk) != 0) return -1;

  uint8_t h[64];
  ed_sha512_ctx ctx;
  ed_sha512_init(&ctx);
  ed_sha512_update(&ctx, sig, 32);
  ed_sha512_update(&ctx, pk, 32);
  if (msg_len > 0 && msg != NULL) ed_sha512_update(&ctx, msg, msg_len);
  ed_sha512_final(&ctx, h);
  ed_reduce(h);

  ed_scalarmult(p, q, h);
  ed_scalarbase(q, sig + 32);
  ed_add(p, q);

  uint8_t t[32];
  ed_pack_point(t, p);

  uint8_t diff = 0;
  for (int i = 0; i < 32; i++) {
    diff |= (uint8_t)(t[i] ^ sig[i]);
  }
  return diff == 0 ? 0 : -1;
}

#ifdef __cplusplus
}
#endif

#endif // HEALTHGUARD_ED25519_REF_H
