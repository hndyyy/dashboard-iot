/**
 * Ascon-AEAD128 & Ascon-Hash256 (NIST SP 800-232)
 * Lightweight Authenticated Encryption with Associated Data (AEAD)
 *
 * Parameters (NIST SP 800-232 Section 4.1):
 *   - Key length:        128 bits (16 bytes)
 *   - Nonce length:      128 bits (16 bytes)
 *   - Tag length:        128 bits (16 bytes)
 *   - Rate (block size): 128 bits (16 bytes)
 *   - Permutation:       Ascon-p[12] (init/final), Ascon-p[8] (AD/PT)
 *   - Byte/Bit order:    Little-endian
 *   - IV (Ascon-AEAD128): 0x00001000808c0001
 *   - IV (Ascon-Hash256): 0x0000080100cc0002
 */

'use strict';

const crypto = require('crypto');

const MASK64 = 0xffffffffffffffffn;
const ASCON_AEAD128_IV = 0x00001000808c0001n;
const ASCON_HASH256_IV = 0x0000080100cc0002n;
const DOMAIN_SEP_BIT = 0x8000000000000000n;

const ROUND_CONSTANTS = [
  0xf0n, 0xe1n, 0xd2n, 0xc3n, 0xb4n, 0xa5n,
  0x96n, 0x87n, 0x78n, 0x69n, 0x5an, 0x4bn
];

function rotr64(x, n) {
  const shift = BigInt(n);
  return ((x >> shift) | (x << (64n - shift))) & MASK64;
}

function load64Le(buf, offset) {
  let x = 0n;
  for (let i = 0; i < 8; i++) {
    x |= BigInt(buf[offset + i]) << BigInt(8 * i);
  }
  return x;
}

function loadBytesLe(buf, offset, len) {
  let x = 0n;
  for (let i = 0; i < len; i++) {
    x |= BigInt(buf[offset + i]) << BigInt(8 * i);
  }
  return x;
}

function store64Le(buf, offset, x) {
  for (let i = 0; i < 8; i++) {
    buf[offset + i] = Number((x >> BigInt(8 * i)) & 0xffn);
  }
}

function storeBytesLe(buf, offset, x, len) {
  for (let i = 0; i < len; i++) {
    buf[offset + i] = Number((x >> BigInt(8 * i)) & 0xffn);
  }
}

function clearLowBytesMask(len) {
  if (len <= 0) return MASK64;
  if (len >= 8) return 0n;
  return MASK64 ^ ((1n << BigInt(8 * len)) - 1n);
}

/**
 * Ascon 320-bit permutation (p_C, p_S, p_L) for `rounds` rounds (12 or 8).
 * @param {BigInt[]} s - 5-element array of 64-bit state words
 * @param {number} rounds - Number of rounds (12 or 8)
 */
function permute(s, rounds) {
  for (let r = 12 - rounds; r < 12; r++) {
    // 1. Addition of round constant (p_C)
    s[2] ^= ROUND_CONSTANTS[r];

    // 2. Substitution layer (p_S) - 5-bit S-box
    s[0] ^= s[4];
    s[4] ^= s[3];
    s[2] ^= s[1];

    const t0 = (~s[0] & MASK64) & s[1];
    const t1 = (~s[1] & MASK64) & s[2];
    const t2 = (~s[2] & MASK64) & s[3];
    const t3 = (~s[3] & MASK64) & s[4];
    const t4 = (~s[4] & MASK64) & s[0];

    s[0] ^= t1;
    s[1] ^= t2;
    s[2] ^= t3;
    s[3] ^= t4;
    s[4] ^= t0;

    s[1] ^= s[0];
    s[0] ^= s[4];
    s[3] ^= s[2];
    s[2] = (~s[2]) & MASK64;

    // 3. Linear diffusion layer (p_L)
    s[0] ^= rotr64(s[0], 19) ^ rotr64(s[0], 28);
    s[1] ^= rotr64(s[1], 61) ^ rotr64(s[1], 39);
    s[2] ^= rotr64(s[2], 1) ^ rotr64(s[2], 6);
    s[3] ^= rotr64(s[3], 10) ^ rotr64(s[3], 17);
    s[4] ^= rotr64(s[4], 7) ^ rotr64(s[4], 41);
  }
}

function toBuffer(input, name) {
  if (Buffer.isBuffer(input)) return input;
  if (input instanceof Uint8Array) return Buffer.from(input);
  if (typeof input === 'string') return Buffer.from(input, 'utf8');
  throw new TypeError(`${name} harus berupa Buffer, Uint8Array, atau string`);
}

function absorbAssociatedData(s, ad) {
  if (ad.length > 0) {
    let i = 0;
    while (i + 16 <= ad.length) {
      s[0] ^= load64Le(ad, i);
      s[1] ^= load64Le(ad, i + 8);
      permute(s, 8);
      i += 16;
    }
    const rem = ad.length - i;
    if (rem >= 8) {
      s[0] ^= load64Le(ad, i);
      s[1] ^= loadBytesLe(ad, i + 8, rem - 8) ^ (0x01n << BigInt(8 * (rem - 8)));
    } else {
      s[0] ^= loadBytesLe(ad, i, rem) ^ (0x01n << BigInt(8 * rem));
    }
    permute(s, 8);
  }
  // Domain separation bit (bit 319 of 320-bit state)
  s[4] ^= DOMAIN_SEP_BIT;
}

/**
 * Encrypt plaintext using NIST SP 800-232 Ascon-AEAD128.
 *
 * @param {Buffer|Uint8Array} key - 16-byte secret key
 * @param {Buffer|Uint8Array} nonce - 16-byte unique nonce
 * @param {Buffer|Uint8Array|string} plaintext - Data to encrypt
 * @param {Buffer|Uint8Array|string} [associatedData] - Optional unencrypted associated data
 * @returns {{ ciphertext: Buffer, tag: Buffer }}
 */
function encrypt(key, nonce, plaintext, associatedData = Buffer.alloc(0)) {
  const kBuf = toBuffer(key, 'key');
  const nBuf = toBuffer(nonce, 'nonce');
  const ptBuf = toBuffer(plaintext, 'plaintext');
  const adBuf = toBuffer(associatedData, 'associatedData');

  if (kBuf.length !== 16) throw new RangeError('Ascon-AEAD128 membutuhkan key tepat 16 byte (128-bit)');
  if (nBuf.length !== 16) throw new RangeError('Ascon-AEAD128 membutuhkan nonce tepat 16 byte (128-bit)');

  const k0 = load64Le(kBuf, 0);
  const k1 = load64Le(kBuf, 8);
  const n0 = load64Le(nBuf, 0);
  const n1 = load64Le(nBuf, 8);

  // Initialization
  const s = [ASCON_AEAD128_IV, k0, k1, n0, n1];
  permute(s, 12);
  s[3] ^= k0;
  s[4] ^= k1;

  // Associated Data
  absorbAssociatedData(s, adBuf);

  // Plaintext Encryption (16-byte blocks)
  const ctBuf = Buffer.alloc(ptBuf.length);
  let i = 0;
  while (i + 16 <= ptBuf.length) {
    s[0] ^= load64Le(ptBuf, i);
    s[1] ^= load64Le(ptBuf, i + 8);
    store64Le(ctBuf, i, s[0]);
    store64Le(ctBuf, i + 8, s[1]);
    permute(s, 8);
    i += 16;
  }

  const rem = ptBuf.length - i;
  if (rem >= 8) {
    s[0] ^= load64Le(ptBuf, i);
    store64Le(ctBuf, i, s[0]);
    const rem2 = rem - 8;
    s[1] ^= loadBytesLe(ptBuf, i + 8, rem2);
    storeBytesLe(ctBuf, i + 8, s[1], rem2);
    s[1] ^= 0x01n << BigInt(8 * rem2);
  } else {
    s[0] ^= loadBytesLe(ptBuf, i, rem);
    storeBytesLe(ctBuf, i, s[0], rem);
    s[0] ^= 0x01n << BigInt(8 * rem);
  }

  // Finalization
  s[2] ^= k0;
  s[3] ^= k1;
  permute(s, 12);
  s[3] ^= k0;
  s[4] ^= k1;

  const tagBuf = Buffer.alloc(16);
  store64Le(tagBuf, 0, s[3]);
  store64Le(tagBuf, 8, s[4]);

  return { ciphertext: ctBuf, tag: tagBuf };
}

/**
 * Decrypt ciphertext and verify authentication tag using NIST SP 800-232 Ascon-AEAD128.
 *
 * @param {Buffer|Uint8Array} key - 16-byte secret key
 * @param {Buffer|Uint8Array} nonce - 16-byte nonce
 * @param {Buffer|Uint8Array} ciphertext - Encrypted payload
 * @param {Buffer|Uint8Array} tag - 16-byte authentication tag
 * @param {Buffer|Uint8Array|string} [associatedData] - Optional associated data
 * @returns {Buffer} Verified plaintext buffer
 * @throws {Error} When authentication tag verification fails
 */
function decrypt(key, nonce, ciphertext, tag, associatedData = Buffer.alloc(0)) {
  const kBuf = toBuffer(key, 'key');
  const nBuf = toBuffer(nonce, 'nonce');
  const ctBuf = toBuffer(ciphertext, 'ciphertext');
  const tagBuf = toBuffer(tag, 'tag');
  const adBuf = toBuffer(associatedData, 'associatedData');

  if (kBuf.length !== 16) throw new RangeError('Ascon-AEAD128 membutuhkan key tepat 16 byte (128-bit)');
  if (nBuf.length !== 16) throw new RangeError('Ascon-AEAD128 membutuhkan nonce tepat 16 byte (128-bit)');
  if (tagBuf.length !== 16) throw new RangeError('Ascon-AEAD128 membutuhkan tag tepat 16 byte (128-bit)');

  const k0 = load64Le(kBuf, 0);
  const k1 = load64Le(kBuf, 8);
  const n0 = load64Le(nBuf, 0);
  const n1 = load64Le(nBuf, 8);

  // Initialization
  const s = [ASCON_AEAD128_IV, k0, k1, n0, n1];
  permute(s, 12);
  s[3] ^= k0;
  s[4] ^= k1;

  // Associated Data
  absorbAssociatedData(s, adBuf);

  // Ciphertext Decryption (16-byte blocks)
  const ptBuf = Buffer.alloc(ctBuf.length);
  let i = 0;
  while (i + 16 <= ctBuf.length) {
    const c0 = load64Le(ctBuf, i);
    const c1 = load64Le(ctBuf, i + 8);
    store64Le(ptBuf, i, s[0] ^ c0);
    store64Le(ptBuf, i + 8, s[1] ^ c1);
    s[0] = c0;
    s[1] = c1;
    permute(s, 8);
    i += 16;
  }

  const rem = ctBuf.length - i;
  if (rem >= 8) {
    const c0 = load64Le(ctBuf, i);
    store64Le(ptBuf, i, s[0] ^ c0);
    s[0] = c0;

    const rem2 = rem - 8;
    const c1 = loadBytesLe(ctBuf, i + 8, rem2);
    storeBytesLe(ptBuf, i + 8, s[1] ^ c1, rem2);
    s[1] = (s[1] & clearLowBytesMask(rem2)) | c1;
    s[1] ^= 0x01n << BigInt(8 * rem2);
  } else {
    const c0 = loadBytesLe(ctBuf, i, rem);
    storeBytesLe(ptBuf, i, s[0] ^ c0, rem);
    s[0] = (s[0] & clearLowBytesMask(rem)) | c0;
    s[0] ^= 0x01n << BigInt(8 * rem);
  }

  // Finalization
  s[2] ^= k0;
  s[3] ^= k1;
  permute(s, 12);
  s[3] ^= k0;
  s[4] ^= k1;

  const expectedTag = Buffer.alloc(16);
  store64Le(expectedTag, 0, s[3]);
  store64Le(expectedTag, 8, s[4]);

  if (!crypto.timingSafeEqual(expectedTag, tagBuf)) {
    ptBuf.fill(0);
    throw new Error('Verifikasi tag Ascon-AEAD128 gagal: data telah dimodifikasi atau kunci/nonce salah');
  }

  return ptBuf;
}

/**
 * Compute 256-bit digest using NIST SP 800-232 Ascon-Hash256.
 * @param {Buffer|Uint8Array|string} message
 * @returns {Buffer} 32-byte digest
 */
function hash256(message) {
  const msgBuf = toBuffer(message, 'message');
  const s = [ASCON_HASH256_IV, 0n, 0n, 0n, 0n];
  permute(s, 12);

  // Absorb 8-byte blocks
  let i = 0;
  while (i + 8 <= msgBuf.length) {
    s[0] ^= load64Le(msgBuf, i);
    permute(s, 12);
    i += 8;
  }
  const rem = msgBuf.length - i;
  s[0] ^= loadBytesLe(msgBuf, i, rem) ^ (0x01n << BigInt(8 * rem));
  permute(s, 12);

  // Squeeze 32 bytes (4 x 8-byte blocks)
  const out = Buffer.alloc(32);
  for (let b = 0; b < 4; b++) {
    store64Le(out, b * 8, s[0]);
    if (b < 3) permute(s, 12);
  }
  return out;
}

module.exports = {
  ALGORITHM: 'ASCON-AEAD128',
  STANDARD: 'NIST SP 800-232',
  KEY_BYTES: 16,
  NONCE_BYTES: 16,
  TAG_BYTES: 16,
  encrypt,
  decrypt,
  hash256
};
