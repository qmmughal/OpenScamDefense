import { webcrypto } from "node:crypto";

const subtle = globalThis.crypto?.subtle || webcrypto.subtle;
const getRandomValues =
  globalThis.crypto?.getRandomValues?.bind(globalThis.crypto) ||
  webcrypto.getRandomValues.bind(webcrypto);

export async function deriveAesGcmKey(passphrase, saltBytes) {
  const enc = new TextEncoder();
  const baseKey = await subtle.importKey(
    "raw",
    enc.encode(String(passphrase)),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return await subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations: 100000, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export class MobileEncryptedHistoryStore {
  constructor() {
    this._records = new Map();
  }

  async save(id, payloadObj, passphrase) {
    const salt = getRandomValues(new Uint8Array(16));
    const iv = getRandomValues(new Uint8Array(12));
    const key = await deriveAesGcmKey(passphrase, salt);
    const plaintext = new TextEncoder().encode(JSON.stringify(payloadObj));
    const ciphertext = new Uint8Array(
      await subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext)
    );
    const envelope = {
      id,
      saltB64: Buffer.from(salt).toString("base64"),
      ivB64: Buffer.from(iv).toString("base64"),
      ciphertextB64: Buffer.from(ciphertext).toString("base64"),
      createdAt: new Date().toISOString(),
    };
    this._records.set(id, envelope);
    return envelope;
  }

  async load(id, passphrase) {
    const env = this._records.get(id);
    if (!env) return null;
    const salt = Uint8Array.from(Buffer.from(env.saltB64, "base64"));
    const iv = Uint8Array.from(Buffer.from(env.ivB64, "base64"));
    const ct = Uint8Array.from(Buffer.from(env.ciphertextB64, "base64"));
    const key = await deriveAesGcmKey(passphrase, salt);
    const decrypted = await subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
    return JSON.parse(new TextDecoder().decode(decrypted));
  }

  deleteById(id) {
    return this._records.delete(id);
  }

  wipeAll() {
    const count = this._records.size;
    this._records.clear();
    return count;
  }

  count() {
    return this._records.size;
  }
}
