/**
 * HealthGuard IoT - Hybrid Cryptographic Protocol Layer
 * Menggabungkan:
 *   1. Ascon-AEAD128 (NIST SP 800-232) -> Kerahasiaan & Integritas payload MQTT
 *   2. EdDSA / Ed25519 (RFC 8032)      -> Autentikasi identitas pengirim, Non-repudiation
 *                                         ringkasan sesi database, dan tanda tangan token sesi
 *
 * Skema Paket MQTT (Encrypt-then-Sign):
 *   AD         = "HG-v1|" + topic + "|" + device_id + "|" + seq
 *   {ct, tag}  = Ascon-AEAD128.encrypt(sharedKey, nonce, plaintextJSON, AD)
 *   transcript = AD || nonce || ct || tag
 *   sig        = Ed25519.sign(senderPrivateKey, transcript)
 */

'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const ascon = require('./ascon');
const eddsa = require('./eddsa');

const PROTOCOL_VERSION = 1;
const PROTOCOL_SUITE = 'ASCON-AEAD128+Ed25519';
const MAX_NONCE_CACHE = 2048;

function parseHexKey16(hexStr, label) {
  const clean = String(hexStr || '').trim().replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{32}$/.test(clean)) {
    throw new RangeError(`${label} harus tepat 32 karakter heksadesimal (16 byte / 128-bit)`);
  }
  return Buffer.from(clean, 'hex');
}

function buildAssociatedData(topic, deviceId, seq) {
  return Buffer.from(`HG-v1|${topic}|${deviceId}|${seq}`, 'utf8');
}

function buildTranscript(adBuf, nonceBuf, ctBuf, tagBuf) {
  return Buffer.concat([adBuf, nonceBuf, ctBuf, tagBuf]);
}

function canonicalSessionPayload(summary) {
  return JSON.stringify({
    session_id: String(summary.session_id || ''),
    patient_id: String(summary.patient_id || ''),
    device_id: String(summary.device_id || ''),
    duration_seconds: Number(summary.duration_seconds || 30),
    avg_heart_rate: summary.avg_heart_rate === undefined ? null : summary.avg_heart_rate,
    avg_spo2: summary.avg_spo2 === undefined ? null : summary.avg_spo2,
    min_heart_rate: summary.min_heart_rate === undefined ? null : summary.min_heart_rate,
    max_heart_rate: summary.max_heart_rate === undefined ? null : summary.max_heart_rate,
    total_samples: Number(summary.total_samples || 0),
    diagnosis: String(summary.diagnosis || ''),
    status: String(summary.status || ''),
    started_at: summary.started_at ? new Date(summary.started_at).toISOString() : '',
    ended_at: summary.ended_at ? new Date(summary.ended_at).toISOString() : ''
  });
}

function base64UrlEncode(buf) {
  return Buffer.from(buf).toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function base64UrlDecode(str) {
  let b64 = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4 !== 0) b64 += '=';
  return Buffer.from(b64, 'base64');
}

function isSecureEnvelope(obj) {
  return Boolean(
    obj &&
    typeof obj === 'object' &&
    obj.v === PROTOCOL_VERSION &&
    obj.alg === ascon.ALGORITHM &&
    obj.sig_alg === eddsa.ALGORITHM &&
    typeof obj.nonce === 'string' &&
    typeof obj.ct === 'string' &&
    typeof obj.tag === 'string' &&
    typeof obj.sig === 'string'
  );
}

/**
 * Create a HealthGuard Crypto Manager instance with key loading,
 * envelope wrap/unwrap, replay protection, session signing, and Ed25519 token signing.
 */
function createCryptoManager(options = {}) {
  const dataDir = options.dataDir || path.resolve(__dirname, '../data');
  const keyFile = options.keyFile || path.join(dataDir, 'crypto_keys.json');
  const defaultDeviceId = options.defaultDeviceId || process.env.DEFAULT_DEVICE_ID || 'device01';
  const enforceCrypto = options.enforceCrypto !== undefined
    ? Boolean(options.enforceCrypto)
    : String(process.env.CRYPTO_ENFORCE ?? 'true').toLowerCase() !== 'false';

  let persisted = null;
  if (fs.existsSync(keyFile)) {
    try {
      persisted = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
    } catch (err) {
      console.warn('[!] Gagal membaca crypto_keys.json, akan menghasilkan kunci baru:', err.message);
    }
  }

  let dirty = false;
  if (!persisted || typeof persisted !== 'object') {
    persisted = {};
    dirty = true;
  }

  // 1. Ascon-AEAD128 128-bit Shared Key
  let asconKeyHex = (options.asconSharedKeyHex || process.env.ASCON_SHARED_KEY || '').trim();
  if (!asconKeyHex) {
    if (persisted.ascon_shared_key) {
      asconKeyHex = persisted.ascon_shared_key;
    } else {
      asconKeyHex = crypto.randomBytes(16).toString('hex');
      persisted.ascon_shared_key = asconKeyHex;
      dirty = true;
    }
  }
  const asconKey = parseHexKey16(asconKeyHex, 'ASCON_SHARED_KEY');

  // 2. Server Ed25519 KeyPair
  let serverSeedHex = (options.serverEd25519SeedHex || process.env.SERVER_ED25519_SEED || '').trim();
  if (!serverSeedHex) {
    if (persisted.server_ed25519_seed) {
      serverSeedHex = persisted.server_ed25519_seed;
    } else {
      serverSeedHex = crypto.randomBytes(32).toString('hex');
      persisted.server_ed25519_seed = serverSeedHex;
      dirty = true;
    }
  }
  const serverKeys = eddsa.keyPairFromSeedHex(serverSeedHex);

  // 3. Simulator / Default Device Ed25519 KeyPair
  let simulatorSeedHex = (options.simulatorEd25519SeedHex || process.env.SIMULATOR_ED25519_SEED || '').trim();
  if (!simulatorSeedHex) {
    if (persisted.device_ed25519_seed) {
      simulatorSeedHex = persisted.device_ed25519_seed;
    } else {
      simulatorSeedHex = crypto.randomBytes(32).toString('hex');
      persisted.device_ed25519_seed = simulatorSeedHex;
      dirty = true;
    }
  }
  const simulatorKeys = eddsa.keyPairFromSeedHex(simulatorSeedHex);

  // Persist generated dev keys if needed
  if (dirty && !options.skipPersist) {
    try {
      if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });
      persisted.server_ed25519_public_key = serverKeys.publicKeyHex;
      persisted.device_ed25519_public_key = simulatorKeys.publicKeyHex;
      persisted.generated_at = persisted.generated_at || new Date().toISOString();
      fs.writeFileSync(keyFile, JSON.stringify(persisted, null, 2), { encoding: 'utf8', mode: 0o600 });
    } catch (err) {
      console.warn('[!] Tidak dapat menyimpan crypto_keys.json:', err.message);
    }
  }

  // 4. Device Ed25519 Public Key Registry (device_id -> { publicKeyHex, publicKey })
  const deviceRegistry = new Map();

  function registerDevicePublicKey(deviceId, publicKeyHex) {
    const pubObj = eddsa.publicKeyFromHex(publicKeyHex);
    deviceRegistry.set(deviceId, {
      publicKeyHex: publicKeyHex.trim().toLowerCase(),
      publicKey: pubObj
    });
  }

  // Register default device key (env DEVICE_ED25519_PUBLIC_KEY overrides generated simulator pubkey)
  const envDevicePubKey = (options.deviceEd25519PublicKeyHex || process.env.DEVICE_ED25519_PUBLIC_KEY || '').trim();
  if (envDevicePubKey) {
    registerDevicePublicKey(defaultDeviceId, envDevicePubKey);
  } else {
    registerDevicePublicKey(defaultDeviceId, simulatorKeys.publicKeyHex);
  }

  // Also register simulator under dedicated key or default device if not conflicting
  const deviceMapJson = options.devicePublicKeysJson || process.env.DEVICE_PUBLIC_KEYS_JSON || '';
  if (deviceMapJson) {
    try {
      const parsed = typeof deviceMapJson === 'string' ? JSON.parse(deviceMapJson) : deviceMapJson;
      for (const [devId, pubHex] of Object.entries(parsed)) {
        if (devId && typeof pubHex === 'string' && pubHex.trim()) {
          registerDevicePublicKey(devId, pubHex);
        }
      }
    } catch (err) {
      console.warn('[!] Gagal mem-parsing DEVICE_PUBLIC_KEYS_JSON:', err.message);
    }
  }

  // Anti-replay state
  const serverOutSeq = new Map();   // deviceId -> monotonic uint32
  const simOutSeq = new Map();      // deviceId -> monotonic uint32
  const deviceLastSeq = new Map();  // deviceId -> last accepted seq
  const seenNonces = new Set();     // bounded FIFO set of hex nonces
  const nonceOrder = [];

  // Telemetry & audit counters
  const stats = {
    verified_packets: 0,
    rejected_packets: 0,
    encrypted_commands_sent: 0,
    signed_sessions: 0,
    last_verified_at: null,
    last_rejection_reason: null
  };

  function recordNonce(nonceHex) {
    if (seenNonces.has(nonceHex)) return false;
    seenNonces.add(nonceHex);
    nonceOrder.push(nonceHex);
    if (nonceOrder.length > MAX_NONCE_CACHE) {
      const oldest = nonceOrder.shift();
      seenNonces.delete(oldest);
    }
    return true;
  }

  function nextSeq(map, deviceId) {
    const next = (map.get(deviceId) || 0) + 1;
    map.set(deviceId, next);
    return next;
  }

  function getDeviceKeyEntry(deviceId) {
    if (deviceRegistry.has(deviceId)) return deviceRegistry.get(deviceId);
    // Fallback to default device key if a single shared device key was configured
    if (deviceRegistry.has(defaultDeviceId)) return deviceRegistry.get(defaultDeviceId);
    return null;
  }

  /**
   * Wrap a plaintext object into an Ascon-AEAD128 encrypted + Ed25519 signed MQTT envelope.
   */
  function wrapEnvelope({ topic, deviceId, payload, signerPrivateKey, seq, nonce }) {
    const seqNum = Number.isInteger(seq) && seq > 0 ? seq : nextSeq(serverOutSeq, deviceId);
    const nonceBuf = nonce ? Buffer.from(nonce) : crypto.randomBytes(ascon.NONCE_BYTES);
    const plaintextBuf = Buffer.from(
      typeof payload === 'string' ? payload : JSON.stringify(payload),
      'utf8'
    );
    const adBuf = buildAssociatedData(topic, deviceId, seqNum);
    const { ciphertext, tag } = ascon.encrypt(asconKey, nonceBuf, plaintextBuf, adBuf);
    const transcript = buildTranscript(adBuf, nonceBuf, ciphertext, tag);
    const sigBuf = eddsa.sign(transcript, signerPrivateKey);

    return {
      v: PROTOCOL_VERSION,
      alg: ascon.ALGORITHM,
      sig_alg: eddsa.ALGORITHM,
      device_id: deviceId,
      seq: seqNum,
      nonce: nonceBuf.toString('base64'),
      ct: ciphertext.toString('base64'),
      tag: tag.toString('base64'),
      sig: sigBuf.toString('base64')
    };
  }

  /**
   * Server -> ESP32 command wrapper (Ascon-AEAD128 + Server Ed25519 signature).
   */
  function wrapServerCommand(topic, deviceId, payloadObj) {
    const envelope = wrapEnvelope({
      topic,
      deviceId,
      payload: payloadObj,
      signerPrivateKey: serverKeys.privateKey,
      seq: nextSeq(serverOutSeq, deviceId)
    });
    stats.encrypted_commands_sent++;
    return envelope;
  }

  /**
   * Built-in Simulator -> Server telemetry/status wrapper (uses Device Ed25519 key + Ascon-AEAD128).
   */
  function wrapSimulatorPacket(topic, deviceId, payloadObj) {
    // Ensure simulator public key is trusted if simulator is active
    if (!deviceRegistry.has(deviceId)) {
      registerDevicePublicKey(deviceId, simulatorKeys.publicKeyHex);
    }
    return wrapEnvelope({
      topic,
      deviceId,
      payload: payloadObj,
      signerPrivateKey: simulatorKeys.privateKey,
      seq: nextSeq(simOutSeq, deviceId)
    });
  }

  /**
   * Verify Ed25519 signature + Anti-replay + Decrypt Ascon-AEAD128 on an incoming MQTT envelope.
   */
  function unwrapDeviceEnvelope(topic, envelope, opts = {}) {
    if (!isSecureEnvelope(envelope)) {
      stats.rejected_packets++;
      stats.last_rejection_reason = 'Format amplop kriptografi tidak valid';
      throw new Error(stats.last_rejection_reason);
    }

    const deviceId = String(envelope.device_id || '').trim();
    const seq = Number(envelope.seq);
    if (!deviceId || !Number.isInteger(seq) || seq < 1) {
      stats.rejected_packets++;
      stats.last_rejection_reason = 'Metadata device_id atau sequence number tidak valid';
      throw new Error(stats.last_rejection_reason);
    }

    // Topic device binding check (health/{deviceId}/...)
    const topicParts = String(topic || '').split('/');
    if (topicParts.length >= 2 && topicParts[0] === 'health' && topicParts[1] !== deviceId) {
      stats.rejected_packets++;
      stats.last_rejection_reason = `Ketidakcocokan device_id topik (${topicParts[1]}) vs amplop (${deviceId})`;
      throw new Error(stats.last_rejection_reason);
    }

    const nonceBuf = Buffer.from(envelope.nonce, 'base64');
    const ctBuf = Buffer.from(envelope.ct, 'base64');
    const tagBuf = Buffer.from(envelope.tag, 'base64');
    const sigBuf = Buffer.from(envelope.sig, 'base64');

    if (nonceBuf.length !== ascon.NONCE_BYTES || tagBuf.length !== ascon.TAG_BYTES || sigBuf.length !== eddsa.SIGNATURE_BYTES) {
      stats.rejected_packets++;
      stats.last_rejection_reason = 'Ukuran nonce, tag Ascon, atau tanda tangan Ed25519 tidak sesuai standar';
      throw new Error(stats.last_rejection_reason);
    }

    // 1. Verify Ed25519 signature FIRST (Encrypt-then-Sign prevents chosen-ciphertext / oracle attacks)
    const adBuf = buildAssociatedData(topic, deviceId, seq);
    const transcript = buildTranscript(adBuf, nonceBuf, ctBuf, tagBuf);

    const keyCandidates = [];
    const registered = getDeviceKeyEntry(deviceId);
    if (registered) keyCandidates.push(registered.publicKey);
    if (opts.allowSimulatorKey && (!registered || registered.publicKeyHex !== simulatorKeys.publicKeyHex)) {
      keyCandidates.push(simulatorKeys.publicKey);
    }

    if (keyCandidates.length === 0) {
      stats.rejected_packets++;
      stats.last_rejection_reason = `Public key Ed25519 untuk perangkat '${deviceId}' belum terdaftar`;
      throw new Error(stats.last_rejection_reason);
    }

    const sigValid = keyCandidates.some((pubKey) => eddsa.verify(transcript, sigBuf, pubKey));
    if (!sigValid) {
      stats.rejected_packets++;
      stats.last_rejection_reason = `Tanda tangan Ed25519 tidak valid untuk perangkat '${deviceId}'`;
      throw new Error(stats.last_rejection_reason);
    }

    // 2. Nonce replay check
    const nonceHex = nonceBuf.toString('hex');
    if (seenNonces.has(nonceHex)) {
      stats.rejected_packets++;
      stats.last_rejection_reason = `Replay attack terdeteksi: nonce duplikat dari '${deviceId}'`;
      throw new Error(stats.last_rejection_reason);
    }

    // 3. Decrypt & verify Ascon-AEAD128 tag
    let plaintextBuf;
    try {
      plaintextBuf = ascon.decrypt(asconKey, nonceBuf, ctBuf, tagBuf, adBuf);
    } catch (err) {
      stats.rejected_packets++;
      stats.last_rejection_reason = err.message;
      throw err;
    }

    const payload = JSON.parse(plaintextBuf.toString('utf8'));

    // 4. Monotonic sequence check (allow seq === 1 reset on authenticated 'online' boot status)
    const lastSeq = deviceLastSeq.get(deviceId) || 0;
    const isBootStatus = topic.endsWith('/status') && payload && payload.status === 'online' && seq === 1;
    if (!isBootStatus && seq <= lastSeq) {
      stats.rejected_packets++;
      stats.last_rejection_reason = `Replay/out-of-order terdeteksi: seq=${seq} <= lastSeq=${lastSeq} untuk '${deviceId}'`;
      throw new Error(stats.last_rejection_reason);
    }

    recordNonce(nonceHex);
    deviceLastSeq.set(deviceId, seq);
    stats.verified_packets++;
    stats.last_verified_at = new Date().toISOString();

    return {
      payload,
      meta: {
        verified: true,
        algorithm: PROTOCOL_SUITE,
        device_id: deviceId,
        seq
      }
    };
  }

  /**
   * Sign a completed clinical session summary using Server Ed25519 Private Key.
   */
  function signSessionSummary(summary) {
    const canonical = canonicalSessionPayload(summary);
    const sig = eddsa.sign(canonical, serverKeys.privateKey);
    stats.signed_sessions++;
    return sig.toString('base64');
  }

  /**
   * Verify a stored session summary against its Ed25519 signature.
   */
  function verifySessionSummary(summary, signatureBase64) {
    if (!summary || !signatureBase64 || typeof signatureBase64 !== 'string') return false;
    try {
      const sigBuf = Buffer.from(signatureBase64, 'base64');
      const canonical = canonicalSessionPayload(summary);
      return eddsa.verify(canonical, sigBuf, serverKeys.publicKey);
    } catch (err) {
      return false;
    }
  }

  /**
   * Create an Ed25519-signed stateless Bearer auth token.
   */
  function createSignedAuthToken(sessionPayload) {
    const body = {
      ...sessionPayload,
      alg: eddsa.ALGORITHM,
      iat: Date.now()
    };
    const encodedBody = base64UrlEncode(Buffer.from(JSON.stringify(body), 'utf8'));
    const sigBuf = eddsa.sign(encodedBody, serverKeys.privateKey);
    return `${encodedBody}.${base64UrlEncode(sigBuf)}`;
  }

  /**
   * Verify an Ed25519-signed Bearer auth token.
   */
  function verifySignedAuthToken(token) {
    if (!token || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [encodedBody, encodedSig] = parts;
    try {
      const sigBuf = base64UrlDecode(encodedSig);
      if (!eddsa.verify(encodedBody, sigBuf, serverKeys.publicKey)) {
        return null;
      }
      const payload = JSON.parse(base64UrlDecode(encodedBody).toString('utf8'));
      if (!payload || typeof payload.expiresAt !== 'number' || Date.now() > payload.expiresAt) {
        return null;
      }
      return payload;
    } catch (err) {
      return null;
    }
  }

  function getStatus() {
    const devices = {};
    for (const [devId, entry] of deviceRegistry.entries()) {
      devices[devId] = {
        public_key_hex: entry.publicKeyHex,
        last_seq: deviceLastSeq.get(devId) || 0
      };
    }
    return {
      protocol_suite: PROTOCOL_SUITE,
      aead: {
        algorithm: ascon.ALGORITHM,
        standard: ascon.STANDARD,
        key_bits: ascon.KEY_BYTES * 8,
        nonce_bits: ascon.NONCE_BYTES * 8,
        tag_bits: ascon.TAG_BYTES * 8
      },
      signature: {
        algorithm: eddsa.ALGORITHM,
        standard: eddsa.STANDARD,
        public_key_bits: eddsa.PUBLIC_KEY_BYTES * 8,
        signature_bits: eddsa.SIGNATURE_BYTES * 8
      },
      enforced: enforceCrypto,
      server_public_key_hex: serverKeys.publicKeyHex,
      simulator_public_key_hex: simulatorKeys.publicKeyHex,
      registered_devices: devices,
      stats: { ...stats }
    };
  }

  return {
    PROTOCOL_VERSION,
    PROTOCOL_SUITE,
    enforceCrypto,
    asconKey,
    serverKeys,
    simulatorKeys,
    isSecureEnvelope,
    registerDevicePublicKey,
    wrapEnvelope,
    wrapServerCommand,
    wrapSimulatorPacket,
    unwrapDeviceEnvelope,
    signSessionSummary,
    verifySessionSummary,
    createSignedAuthToken,
    verifySignedAuthToken,
    getStatus,
    resetDeviceReplayState(deviceId) {
      deviceLastSeq.delete(deviceId);
    }
  };
}

module.exports = {
  PROTOCOL_VERSION,
  PROTOCOL_SUITE,
  buildAssociatedData,
  buildTranscript,
  canonicalSessionPayload,
  isSecureEnvelope,
  createCryptoManager
};
