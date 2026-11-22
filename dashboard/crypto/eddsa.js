/**
 * EdDSA (Ed25519 - RFC 8032) Helper Module
 * Menggunakan implementasi native Node.js crypto (OpenSSL) dengan antarmuka
 * raw 32-byte seed & raw 32-byte public key agar 100% kompatibel dengan ESP32.
 */

'use strict';

const crypto = require('crypto');

// ASN.1 DER prefixes untuk konversi raw 32-byte Ed25519 keys <-> KeyObject
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function parseHex32(hexStr, label) {
  if (typeof hexStr !== 'string') {
    throw new TypeError(`${label} harus berupa string heksadesimal 64 karakter (32 byte)`);
  }
  const clean = hexStr.trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new RangeError(`${label} tidak valid: harus tepat 64 karakter heksadesimal (32 byte)`);
  }
  return Buffer.from(clean, 'hex');
}

function privateKeyFromSeed(seedBuf) {
  if (!Buffer.isBuffer(seedBuf) || seedBuf.length !== 32) {
    throw new RangeError('Ed25519 private seed harus tepat 32 byte');
  }
  const der = Buffer.concat([ED25519_PKCS8_PREFIX, seedBuf]);
  return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

function publicKeyFromRaw(pubBuf) {
  if (!Buffer.isBuffer(pubBuf) || pubBuf.length !== 32) {
    throw new RangeError('Ed25519 public key harus tepat 32 byte');
  }
  const der = Buffer.concat([ED25519_SPKI_PREFIX, pubBuf]);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

function exportRawPublicKey(publicKeyObj) {
  const spki = publicKeyObj.export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32);
}

/**
 * Derive Ed25519 key pair from a 32-byte hex seed.
 * @param {string} seedHex - 64-char hex seed
 */
function keyPairFromSeedHex(seedHex) {
  const seed = parseHex32(seedHex, 'Ed25519 seed');
  const privateKey = privateKeyFromSeed(seed);
  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeyRaw = exportRawPublicKey(publicKey);

  return {
    seedHex: seed.toString('hex'),
    publicKeyHex: publicKeyRaw.toString('hex'),
    privateKey,
    publicKey
  };
}

/**
 * Generate a fresh cryptographically secure Ed25519 key pair.
 */
function generateKeyPair() {
  const seed = crypto.randomBytes(32);
  return keyPairFromSeedHex(seed.toString('hex'));
}

/**
 * Create a Node.js KeyObject from a 64-char hex Ed25519 public key.
 * @param {string} publicKeyHex
 */
function publicKeyFromHex(publicKeyHex) {
  const raw = parseHex32(publicKeyHex, 'Ed25519 public key');
  return publicKeyFromRaw(raw);
}

/**
 * Sign a message using Ed25519 (RFC 8032 PureEdDSA).
 * @param {Buffer|Uint8Array|string} message
 * @param {crypto.KeyObject} privateKey
 * @returns {Buffer} 64-byte Ed25519 signature
 */
function sign(message, privateKey) {
  const msgBuf = Buffer.isBuffer(message)
    ? message
    : (message instanceof Uint8Array ? Buffer.from(message) : Buffer.from(String(message), 'utf8'));
  return crypto.sign(null, msgBuf, privateKey);
}

/**
 * Verify an Ed25519 signature.
 * @param {Buffer|Uint8Array|string} message
 * @param {Buffer|Uint8Array} signature - 64-byte signature
 * @param {crypto.KeyObject} publicKey
 * @returns {boolean}
 */
function verify(message, signature, publicKey) {
  const msgBuf = Buffer.isBuffer(message)
    ? message
    : (message instanceof Uint8Array ? Buffer.from(message) : Buffer.from(String(message), 'utf8'));
  const sigBuf = Buffer.isBuffer(signature) ? signature : Buffer.from(signature);
  if (sigBuf.length !== 64) return false;
  try {
    return crypto.verify(null, msgBuf, publicKey, sigBuf);
  } catch (err) {
    return false;
  }
}

module.exports = {
  ALGORITHM: 'Ed25519',
  STANDARD: 'RFC 8032 (EdDSA)',
  SEED_BYTES: 32,
  PUBLIC_KEY_BYTES: 32,
  SIGNATURE_BYTES: 64,
  generateKeyPair,
  keyPairFromSeedHex,
  publicKeyFromHex,
  sign,
  verify
};
