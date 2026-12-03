import { argon2id } from 'hash-wasm';

const CRYPTO_VERSION = 1 as const;
const AES_ALGORITHM = 'AES-256-GCM' as const;

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Initial Argon2id profile.
 * These parameters are provisional until device benchmarking.
 * memorySize is expressed in KiB.
 */
const KDF_PROFILE = {
  algorithm: 'argon2id' as const,
  version: 1 as const,
  memorySize: 65536,
  iterations: 3,
  parallelism: 1,
  hashLength: 32,
};

export interface VaultKeyEnvelope {
  version: typeof CRYPTO_VERSION;
  kdf: typeof KDF_PROFILE & {
    salt: string;
  };
  wrapping: {
    algorithm: typeof AES_ALGORITHM;
    nonce: string;
    ciphertext: string;
  };
}

export interface EncryptedVaultRecord {
  version: typeof CRYPTO_VERSION;
  algorithm: typeof AES_ALGORITHM;
  nonce: string;
  ciphertext: string;
}

export interface CreatedVault {
  vaultKey: CryptoKey;
  keyEnvelope: VaultKeyEnvelope;
}

/**
 * Ensure the browser supports secure cryptographic operations.
 */
function ensureCryptoAvailable(): void {
  if (
    typeof globalThis.crypto === 'undefined' ||
    !globalThis.crypto.subtle ||
    !globalThis.crypto.getRandomValues
  ) {
    throw new Error(
      'Secure browser cryptography is unavailable.'
    );
  }
}

/**
 * Create a guaranteed ArrayBuffer-backed copy for Web Crypto.
 * Compatible with TypeScript 7 typed-array definitions.
 */
function toArrayBuffer(
  bytes: Uint8Array
): ArrayBuffer {
  const buffer = new ArrayBuffer(bytes.byteLength);

  new Uint8Array(buffer).set(bytes);

  return buffer;
}

/**
 * Generate cryptographically secure random bytes.
 */
function randomBytes(length: number): Uint8Array {
  ensureCryptoAvailable();

  return globalThis.crypto.getRandomValues(
    new Uint8Array(length)
  );
}

/**
 * Convert bytes into Base64URL without padding.
 */
function encodeBase64Url(bytes: Uint8Array): string {
  let binary = '';

  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }

  return btoa(binary)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

/**
 * Decode Base64URL and validate its format.
 */
function decodeBase64Url(value: string): Uint8Array {
  if (
    typeof value !== 'string' ||
    !/^[A-Za-z0-9_-]+$/.test(value)
  ) {
    throw new Error('Invalid encrypted data encoding.');
  }

  const base64 = value
    .replace(/-/g, '+')
    .replace(/_/g, '/');

  const padded = base64.padEnd(
    Math.ceil(base64.length / 4) * 4,
    '='
  );

  try {
    const binary = atob(padded);

    return Uint8Array.from(
      binary,
      (character) => character.charCodeAt(0)
    );
  } catch {
    throw new Error('Invalid encrypted data encoding.');
  }
}

/**
 * Derive an AES-256-GCM wrapping key using Argon2id.
 */
async function deriveWrappingKey(
  masterPassword: string,
  salt: Uint8Array
): Promise<CryptoKey> {
  ensureCryptoAvailable();

  if (
    typeof masterPassword !== 'string' ||
    masterPassword.length === 0
  ) {
    throw new Error('Master password cannot be empty.');
  }

  if (salt.length !== 16) {
    throw new Error('Invalid vault salt.');
  }

  const normalizedPassword = encoder.encode(
    masterPassword.normalize('NFC')
  );

  let derivedBytes: Uint8Array | null = null;

  try {
    derivedBytes = await argon2id({
      password: normalizedPassword,
      salt,
      parallelism: KDF_PROFILE.parallelism,
      iterations: KDF_PROFILE.iterations,
      memorySize: KDF_PROFILE.memorySize,
      hashLength: KDF_PROFILE.hashLength,
      outputType: 'binary',
    });

    return await globalThis.crypto.subtle.importKey(
      'raw',
      toArrayBuffer(derivedBytes),
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    normalizedPassword.fill(0);
    derivedBytes?.fill(0);
  }
}

/**
 * Import raw vault key bytes as a non-extractable AES key.
 */
async function importVaultKey(
  rawKey: Uint8Array
): Promise<CryptoKey> {
  if (rawKey.length !== 32) {
    throw new Error('Invalid vault encryption key.');
  }

  return globalThis.crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Create a new vault and wrap its random encryption key
 * using a key derived from the user's master password.
 */
export async function createVault(
  masterPassword: string
): Promise<CreatedVault> {
  ensureCryptoAvailable();

  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const rawVaultKey = randomBytes(32);

  let wrappingKey: CryptoKey | null = null;

  try {
    wrappingKey = await deriveWrappingKey(
      masterPassword,
      salt
    );

    const vaultKey = await importVaultKey(rawVaultKey);

    const additionalData = encoder.encode(
      'unwind-ofa:vault-key:v1'
    );

    const encryptedKey = await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData,
        tagLength: 128,
      },
      wrappingKey,
      toArrayBuffer(rawVaultKey)
    );

    const keyEnvelope: VaultKeyEnvelope = {
      version: CRYPTO_VERSION,
      kdf: {
        ...KDF_PROFILE,
        salt: encodeBase64Url(salt),
      },
      wrapping: {
        algorithm: AES_ALGORITHM,
        nonce: encodeBase64Url(nonce),
        ciphertext: encodeBase64Url(
          new Uint8Array(encryptedKey)
        ),
      },
    };

    return {
      vaultKey,
      keyEnvelope,
    };
  } finally {
    rawVaultKey.fill(0);
    salt.fill(0);
    nonce.fill(0);
  }
}

/**
 * Validate the stored envelope before performing expensive KDF work.
 */
function validateKeyEnvelope(
  envelope: VaultKeyEnvelope
): void {
  if (
    !envelope ||
    envelope.version !== CRYPTO_VERSION ||
    envelope.kdf?.algorithm !== KDF_PROFILE.algorithm ||
    envelope.kdf?.version !== KDF_PROFILE.version ||
    envelope.kdf?.memorySize !== KDF_PROFILE.memorySize ||
    envelope.kdf?.iterations !== KDF_PROFILE.iterations ||
    envelope.kdf?.parallelism !== KDF_PROFILE.parallelism ||
    envelope.kdf?.hashLength !== KDF_PROFILE.hashLength ||
    envelope.wrapping?.algorithm !== AES_ALGORITHM
  ) {
    throw new Error('Unsupported or invalid vault format.');
  }
}

/**
 * Unlock an existing vault using its master password.
 */
export async function unlockVault(
  masterPassword: string,
  envelope: VaultKeyEnvelope
): Promise<CryptoKey> {
  ensureCryptoAvailable();
  validateKeyEnvelope(envelope);

  const salt = decodeBase64Url(envelope.kdf.salt);
  const nonce = decodeBase64Url(envelope.wrapping.nonce);
  const ciphertext = decodeBase64Url(
    envelope.wrapping.ciphertext
  );

  if (
    salt.length !== 16 ||
    nonce.length !== 12 ||
    ciphertext.length !== 48
  ) {
    throw new Error('Invalid vault key envelope.');
  }

  let wrappingKey: CryptoKey | null = null;
  let rawVaultKey: Uint8Array | null = null;

  try {
    wrappingKey = await deriveWrappingKey(
      masterPassword,
      salt
    );

    const decrypted = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData: encoder.encode(
          'unwind-ofa:vault-key:v1'
        ),
        tagLength: 128,
      },
      wrappingKey,
      toArrayBuffer(ciphertext)
    );

    rawVaultKey = new Uint8Array(decrypted);

    return await importVaultKey(rawVaultKey);
  } catch {
    throw new Error(
      'Unable to unlock vault. Check your master password or vault data.'
    );
  } finally {
    salt.fill(0);
    nonce.fill(0);
    ciphertext.fill(0);
    rawVaultKey?.fill(0);
  }
}

/**
 * Encrypt a credential or other JSON-compatible vault record.
 * The context should identify the record, preventing ciphertext
 * from being silently moved between records.
 */
export async function encryptVaultRecord<T>(
  vaultKey: CryptoKey,
  value: T,
  context: string
): Promise<EncryptedVaultRecord> {
  ensureCryptoAvailable();

  if (!context || context.length > 256) {
    throw new Error('Invalid encryption context.');
  }

  const nonce = randomBytes(12);
  const plaintext = encoder.encode(JSON.stringify(value));

  try {
    const encrypted = await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData: encoder.encode(
          `unwind-ofa:record:v1:${context}`
        ),
        tagLength: 128,
      },
      vaultKey,
      plaintext
    );

    return {
      version: CRYPTO_VERSION,
      algorithm: AES_ALGORITHM,
      nonce: encodeBase64Url(nonce),
      ciphertext: encodeBase64Url(
        new Uint8Array(encrypted)
      ),
    };
  } finally {
    nonce.fill(0);
    plaintext.fill(0);
  }
}

/**
 * Authenticate and decrypt an encrypted vault record.
 */
export async function decryptVaultRecord<T>(
  vaultKey: CryptoKey,
  encryptedRecord: EncryptedVaultRecord,
  context: string
): Promise<T> {
  ensureCryptoAvailable();

  if (
    !encryptedRecord ||
    encryptedRecord.version !== CRYPTO_VERSION ||
    encryptedRecord.algorithm !== AES_ALGORITHM ||
    !context ||
    context.length > 256
  ) {
    throw new Error('Invalid encrypted vault record.');
  }

  const nonce = decodeBase64Url(encryptedRecord.nonce);
  const ciphertext = decodeBase64Url(
    encryptedRecord.ciphertext
  );

  if (nonce.length !== 12 || ciphertext.length < 16) {
    throw new Error('Invalid encrypted vault record.');
  }

  let plaintext: Uint8Array | null = null;

  try {
    const decrypted = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData: encoder.encode(
          `unwind-ofa:record:v1:${context}`
        ),
        tagLength: 128,
      },
      vaultKey,
     toArrayBuffer(ciphertext)
    );

    plaintext = new Uint8Array(decrypted);

    return JSON.parse(
      decoder.decode(plaintext)
    ) as T;
  } catch {
    throw new Error(
      'Unable to decrypt vault record. The data may have been modified.'
    );
  } finally {
    nonce.fill(0);
    ciphertext.fill(0);
    plaintext?.fill(0);
  }
}