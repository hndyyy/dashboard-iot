#!/usr/bin/env node
/**
 * HealthGuard IoT - Cryptographic Key Generator (Ascon-AEAD128 + Ed25519)
 * Menghasilkan kunci simetris Ascon-AEAD128 (128-bit) serta pasangan kunci
 * Ed25519 untuk Backend Server dan Perangkat ESP32.
 *
 * Penggunaan:
 *   npm run keygen
 */

'use strict';

const crypto = require('crypto');
const eddsa = require('../crypto/eddsa');

function hexToCArray(hexStr, name) {
  const bytes = [];
  for (let i = 0; i < hexStr.length; i += 2) {
    bytes.push(`0x${hexStr.slice(i, i + 2)}`);
  }
  const lines = [];
  for (let i = 0; i < bytes.length; i += 8) {
    lines.push('  ' + bytes.slice(i, i + 8).join(', '));
  }
  return `const uint8_t ${name}[${bytes.length}] = {\n${lines.join(',\n')}\n};`;
}

const asconKeyHex = crypto.randomBytes(16).toString('hex');
const serverKeys = eddsa.generateKeyPair();
const deviceKeys = eddsa.generateKeyPair();

console.log('====================================================================');
console.log('HealthGuard IoT - Kunci Kriptografi Ascon-AEAD128 + EdDSA (Ed25519)');
console.log('====================================================================\n');

console.log('# --- 1. Tempelkan ke file .env (Backend Server) ---');
console.log('CRYPTO_ENFORCE=true');
console.log(`ASCON_SHARED_KEY=${asconKeyHex}`);
console.log(`SERVER_ED25519_SEED=${serverKeys.seedHex}`);
console.log(`DEVICE_ED25519_PUBLIC_KEY=${deviceKeys.publicKeyHex}`);
console.log(`SIMULATOR_ED25519_SEED=${deviceKeys.seedHex}`);
console.log(`# Server Public Key (referensi): ${serverKeys.publicKeyHex}\n`);

console.log('// --- 2. Tempelkan ke perangkat/firmware/health_monitor.ino (ESP32) ---');
console.log(hexToCArray(asconKeyHex, 'ASCON_SHARED_KEY'));
console.log('');
console.log(hexToCArray(deviceKeys.seedHex, 'DEVICE_ED25519_SEED'));
console.log('');
console.log(hexToCArray(serverKeys.publicKeyHex, 'SERVER_ED25519_PUBKEY'));
console.log('\n====================================================================');
