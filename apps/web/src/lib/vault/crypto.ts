import { argon2id } from 'hash-wasm';

const CRYPTO_VERSION = 1 as const;
const CRYPTO_VERSION_V2 = 2 as const;

const AES_ALGORITHM = 'AES-256-GCM' as const;
const V2_KDF_ALGORITHM = 'HKDF-SHA-256' as const;
const V2_KDF_INFO_PREFIX = 'unwind-ofa:vault-key:v2';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Initial Argon2id profile for V1 compatibility.
 * Memory size is expressed in KiB.
 */
const KDF_PROFILE = {
  algorithm: 'argon2id' as const,
  version: 1 as const,
  memorySize: 65536,
  iterations: 3,
  parallelism: 1,
  hashLength: 32,
};

/**
 * Existing V1 envelope. Retained for compatibility.
 */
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

/**
 * One independent VEK wrap for one registered passkey.
 */
export interface VaultPasskeyWrapV2 {
  credentialId: string;
  kdf: {
    algorithm: typeof V2_KDF_ALGORITHM;
    salt: string;
    info: string;
  };
  wrapping: {
    algorithm: typeof AES_ALGORITHM;
    nonce: string;
    ciphertext: string;
  };
}

/**
 * V2 envelope supporting multiple registered passkeys.
 *
 * Every wrap encrypts the same random VEK using a
 * different passkey PRF result and independent salt.
 */
export interface VaultKeyEnvelopeV2 {
  version: typeof CRYPTO_VERSION_V2;
  keyId: string;
  wraps: VaultPasskeyWrapV2[];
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

export interface CreatedVaultV2 {
  vaultKey: CryptoKey;
  keyEnvelope: VaultKeyEnvelopeV2;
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
 * Create an ArrayBuffer-backed copy for Web Crypto.
 */
function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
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
 * Decode Base64URL.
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
 * Validate a WebAuthn credential ID.
 *
 * SimpleWebAuthn returns credential IDs as Base64URL strings.
 */
function validateCredentialId(credentialId: string): void {
  if (
    typeof credentialId !== 'string' ||
    credentialId.length < 1 ||
    credentialId.length > 1024 ||
    !/^[A-Za-z0-9_-]+$/.test(credentialId)
  ) {
    throw new Error('Invalid passkey credential identifier.');
  }
}

/**
 * Validate the authenticated OFA account identifier.
 *
 * This must be the stable account ID obtained from the
 * authenticated OFA session, never arbitrary user input.
 */
function validateVaultAccountId(accountId: string): void {
  if (
    typeof accountId !== 'string' ||
    accountId.trim().length === 0 ||
    accountId.length > 256 ||
    /[\u0000-\u001F\u007F]/.test(accountId)
  ) {
    throw new Error('Invalid OFA account identifier.');
  }
}

/**
 * V1: derive an AES-256-GCM wrapping key using Argon2id.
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
 * V2: derive an AES-256-GCM wrapping key from a passkey PRF result.
 *
 * The caller's PRF buffer is not modified.
 */
async function derivePrfWrappingKey(
  prfResult: Uint8Array,
  salt: Uint8Array,
  info: string
): Promise<CryptoKey> {
  ensureCryptoAvailable();

  if (
    !(prfResult instanceof Uint8Array) ||
    prfResult.length !== 32
  ) {
    throw new Error(
      'A valid 32-byte passkey PRF result is required.'
    );
  }

  if (
    !(salt instanceof Uint8Array) ||
    salt.length !== 32
  ) {
    throw new Error('Invalid Vault V2 salt.');
  }

  const prfCopy = new Uint8Array(prfResult);
  const infoBytes = encoder.encode(info);

  try {
    const keyMaterial = await globalThis.crypto.subtle.importKey(
      'raw',
      toArrayBuffer(prfCopy),
      'HKDF',
      false,
      ['deriveKey']
    );

    return await globalThis.crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: toArrayBuffer(salt),
        info: infoBytes,
      },
      keyMaterial,
      {
        name: 'AES-GCM',
        length: 256,
      },
      false,
      ['encrypt', 'decrypt']
    );
  } finally {
    prfCopy.fill(0);
    infoBytes.fill(0);
  }
}

/**
 * Import raw Vault key bytes as a non-extractable AES key.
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
 * V1: create a vault using a master password.
 * Retained for compatibility and testing.
 */
export async function createVault(
  masterPassword: string
): Promise<CreatedVault> {
  ensureCryptoAvailable();

  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const rawVaultKey = randomBytes(32);

  try {
    const wrappingKey = await deriveWrappingKey(
      masterPassword,
      salt
    );

    const vaultKey = await importVaultKey(rawVaultKey);

    const encryptedKey = await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData: encoder.encode(
          'unwind-ofa:vault-key:v1'
        ),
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

    return { vaultKey, keyEnvelope };
  } finally {
    rawVaultKey.fill(0);
    salt.fill(0);
    nonce.fill(0);
  }
}

/**
 * Generate a fresh 32-byte salt for WebAuthn PRF evaluation.
 *
 * Call this BEFORE navigator.credentials.get().
 * Use the resulting bytes as the PRF eval.first value.
 *
 * Do not generate a different salt when creating the envelope.
 */
export function generateVaultPrfSalt(): Uint8Array {
  return randomBytes(32);
}

/**
 * Build the cryptographic context for one passkey wrap.
 *
 * HKDF and AES-GCM are bound to the OFA account,
 * Vault key ID, and exact registered credential ID.
 */
function getV2WrapContext(
  accountId: string,
  keyId: string,
  credentialId: string
): string {
  validateVaultAccountId(accountId);
  validateCredentialId(credentialId);

  if (!/^[A-Za-z0-9_-]{22}$/.test(keyId)) {
    throw new Error('Invalid Vault V2 key identifier.');
  }

  return `${V2_KDF_INFO_PREFIX}:${accountId}:${keyId}:${credentialId}`;
}

/**
 * Create one passkey wrap around an existing raw VEK.
 */
async function createPasskeyWrap(
  accountId: string,
  rawVaultKey: Uint8Array,
  prfResult: Uint8Array,
  credentialId: string,
  keyId: string,
  salt: Uint8Array
): Promise<VaultPasskeyWrapV2> {
  validateVaultAccountId(accountId);
  validateCredentialId(credentialId);

  if (
    !(rawVaultKey instanceof Uint8Array) ||
    rawVaultKey.length !== 32
  ) {
    throw new Error('Invalid vault encryption key.');
  }

  if (
    !(prfResult instanceof Uint8Array) ||
    prfResult.length !== 32
  ) {
    throw new Error(
      'A valid 32-byte passkey PRF result is required.'
    );
  }

  if (
    !(salt instanceof Uint8Array) ||
    salt.length !== 32
  ) {
    throw new Error('Invalid Vault V2 salt.');
  }

  const nonce = randomBytes(12);
  const info = getV2WrapContext(
    accountId,
    keyId,
    credentialId
  );

  try {
    const wrappingKey = await derivePrfWrappingKey(
      prfResult,
      salt,
      info
    );

    const encryptedKey = await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData: encoder.encode(info),
        tagLength: 128,
      },
      wrappingKey,
      toArrayBuffer(rawVaultKey)
    );

    return {
      credentialId,
      kdf: {
        algorithm: V2_KDF_ALGORITHM,
        salt: encodeBase64Url(salt),
        info,
      },
      wrapping: {
        algorithm: AES_ALGORITHM,
        nonce: encodeBase64Url(nonce),
        ciphertext: encodeBase64Url(
          new Uint8Array(encryptedKey)
        ),
      },
    };
  } finally {
    nonce.fill(0);
  }
}

/**
 * V2: create a Vault using a passkey PRF result.
 *
 * accountId must come from the authenticated OFA session.
 *
 * The salt must be generated with generateVaultPrfSalt()
 * BEFORE requesting the browser's WebAuthn PRF evaluation.
 *
 * The same salt must be supplied here.
 */
export async function createVaultV2(
  accountId: string,
  prfResult: Uint8Array,
  credentialId: string,
  prfSalt: Uint8Array
): Promise<CreatedVaultV2> {
  ensureCryptoAvailable();
  validateVaultAccountId(accountId);
  validateCredentialId(credentialId);

  if (
    !(prfResult instanceof Uint8Array) ||
    prfResult.length !== 32
  ) {
    throw new Error(
      'A valid 32-byte passkey PRF result is required.'
    );
  }

  if (
    !(prfSalt instanceof Uint8Array) ||
    prfSalt.length !== 32
  ) {
    throw new Error(
      'A valid 32-byte Vault PRF salt is required.'
    );
  }

  const rawVaultKey = randomBytes(32);
  const keyIdBytes = randomBytes(16);

  try {
    const keyId = encodeBase64Url(keyIdBytes);

    const vaultKey = await importVaultKey(rawVaultKey);

    const firstWrap = await createPasskeyWrap(
      accountId,
      rawVaultKey,
      prfResult,
      credentialId,
      keyId,
      prfSalt
    );

    const keyEnvelope: VaultKeyEnvelopeV2 = {
      version: CRYPTO_VERSION_V2,
      keyId,
      wraps: [firstWrap],
    };

    return { vaultKey, keyEnvelope };
  } finally {
    rawVaultKey.fill(0);
    keyIdBytes.fill(0);
  }
}

/**
 * V1: validate the stored envelope before expensive KDF work.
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
 * Validate one V2 passkey wrap against the expected account and key.
 */
function validatePasskeyWrapV2(
  accountId: string,
  wrap: VaultPasskeyWrapV2,
  keyId: string
): void {
  if (
    !wrap ||
    typeof wrap !== 'object' ||
    typeof wrap.credentialId !== 'string' ||
    !wrap.kdf ||
    typeof wrap.kdf !== 'object' ||
    !wrap.wrapping ||
    typeof wrap.wrapping !== 'object' ||
    wrap.kdf.algorithm !== V2_KDF_ALGORITHM ||
    wrap.wrapping.algorithm !== AES_ALGORITHM
  ) {
    throw new Error('Invalid Vault V2 passkey wrap.');
  }

  validateCredentialId(wrap.credentialId);

  const expectedInfo = getV2WrapContext(
    accountId,
    keyId,
    wrap.credentialId
  );

  if (wrap.kdf.info !== expectedInfo) {
    throw new Error(
      'Invalid Vault V2 key derivation context.'
    );
  }

  const salt = decodeBase64Url(wrap.kdf.salt);
  const nonce = decodeBase64Url(wrap.wrapping.nonce);
  const ciphertext = decodeBase64Url(
    wrap.wrapping.ciphertext
  );

  try {
    if (
      salt.length !== 32 ||
      nonce.length !== 12 ||
      ciphertext.length !== 48
    ) {
      throw new Error('Invalid Vault V2 key wrap data.');
    }
  } finally {
    salt.fill(0);
    nonce.fill(0);
    ciphertext.fill(0);
  }
}

/**
 * V2: validate the stored multi-passkey envelope.
 *
 * The expected account ID is required. An envelope created
 * for another OFA account will fail validation.
 */
export function validateVaultEnvelopeV2(
  accountId: string,
  envelope: VaultKeyEnvelopeV2
): void {
  validateVaultAccountId(accountId);

  if (
    !envelope ||
    envelope.version !== CRYPTO_VERSION_V2 ||
    typeof envelope.keyId !== 'string' ||
    !/^[A-Za-z0-9_-]{22}$/.test(envelope.keyId) ||
    !Array.isArray(envelope.wraps) ||
    envelope.wraps.length < 1 ||
    envelope.wraps.length > 50
  ) {
    throw new Error(
      'Unsupported or invalid Vault V2 format.'
    );
  }

  const credentialIds = new Set<string>();

  for (const wrap of envelope.wraps) {
    validatePasskeyWrapV2(
      accountId,
      wrap,
      envelope.keyId
    );

    if (credentialIds.has(wrap.credentialId)) {
      throw new Error(
        'Duplicate passkey wrap in Vault V2 envelope.'
      );
    }

    credentialIds.add(wrap.credentialId);
  }
}

/**
 * Find the V2 wrap for the selected registered passkey.
 */
function getPasskeyWrap(
  accountId: string,
  envelope: VaultKeyEnvelopeV2,
  credentialId: string
): VaultPasskeyWrapV2 {
  validateCredentialId(credentialId);
  validateVaultEnvelopeV2(accountId, envelope);

  const wrap = envelope.wraps.find(
    (item) => item.credentialId === credentialId
  );

  if (!wrap) {
    throw new Error(
      'This passkey is not authorized to unlock this Vault.'
    );
  }

  return wrap;
}

/**
 * Return the stored PRF salt for a selected V2 passkey.
 *
 * The envelope is validated against the authenticated account
 * before the salt is returned.
 *
 * The caller should clear the returned bytes after WebAuthn use.
 */
export function getVaultPasskeyPrfSaltV2(
  accountId: string,
  credentialId: string,
  envelope: VaultKeyEnvelopeV2
): Uint8Array {
  const wrap = getPasskeyWrap(
    accountId,
    envelope,
    credentialId
  );

  const salt = decodeBase64Url(wrap.kdf.salt);

  if (salt.length !== 32) {
    salt.fill(0);
    throw new Error('Invalid Vault V2 PRF salt.');
  }

  return salt;
}

/**
 * Decrypt the VEK bytes using one passkey wrap.
 *
 * This helper returns temporary raw key bytes.
 * Callers must clear them in a finally block.
 */
async function unwrapVaultKeyBytesV2(
  accountId: string,
  prfResult: Uint8Array,
  credentialId: string,
  envelope: VaultKeyEnvelopeV2
): Promise<Uint8Array> {
  validateVaultAccountId(accountId);

  if (
    !(prfResult instanceof Uint8Array) ||
    prfResult.length !== 32
  ) {
    throw new Error(
      'A valid 32-byte passkey PRF result is required.'
    );
  }

  const wrap = getPasskeyWrap(
    accountId,
    envelope,
    credentialId
  );

  const salt = decodeBase64Url(wrap.kdf.salt);
  const nonce = decodeBase64Url(wrap.wrapping.nonce);
  const ciphertext = decodeBase64Url(
    wrap.wrapping.ciphertext
  );

  try {
    const wrappingKey = await derivePrfWrappingKey(
      prfResult,
      salt,
      wrap.kdf.info
    );

    const decrypted = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(nonce),
        additionalData: encoder.encode(wrap.kdf.info),
        tagLength: 128,
      },
      wrappingKey,
      toArrayBuffer(ciphertext)
    );

    const rawVaultKey = new Uint8Array(decrypted);

    if (rawVaultKey.length !== 32) {
      rawVaultKey.fill(0);
      throw new Error('Invalid decrypted Vault key.');
    }

    return rawVaultKey;
  } finally {
    salt.fill(0);
    nonce.fill(0);
    ciphertext.fill(0);
  }
}

/**
 * V1: unlock an existing vault using its master password.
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

  let rawVaultKey: Uint8Array | null = null;

  try {
    const wrappingKey = await deriveWrappingKey(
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
 * V2: unlock the Vault using the selected registered passkey.
 *
 * accountId must come from the authenticated OFA session.
 *
 * The caller must evaluate WebAuthn PRF using the salt stored
 * in the matching envelope wrap.
 */
export async function unlockVaultV2(
  accountId: string,
  prfResult: Uint8Array,
  credentialId: string,
  envelope: VaultKeyEnvelopeV2
): Promise<CryptoKey> {
  ensureCryptoAvailable();
  validateVaultAccountId(accountId);

  let rawVaultKey: Uint8Array | null = null;

  try {
    rawVaultKey = await unwrapVaultKeyBytesV2(
      accountId,
      prfResult,
      credentialId,
      envelope
    );

    return await importVaultKey(rawVaultKey);
  } catch {
    throw new Error(
      'Unable to unlock Vault. The account, passkey, or vault data may be incorrect.'
    );
  } finally {
    rawVaultKey?.fill(0);
  }
}

/**
 * Add another registered passkey to an existing V2 Vault.
 *
 * The existing passkey PRF result unwraps the VEK.
 * The new passkey PRF result creates another independent wrap.
 *
 * No saved credential records need to be re-encrypted.
 *
 * accountId must come from the authenticated OFA session.
 *
 * The new passkey's PRF salt must be generated and evaluated
 * by WebAuthn before calling this function.
 */
export async function addVaultPasskeyWrapV2(
  accountId: string,
  existingPrfResult: Uint8Array,
  existingCredentialId: string,
  newPrfResult: Uint8Array,
  newCredentialId: string,
  newPrfSalt: Uint8Array,
  envelope: VaultKeyEnvelopeV2
): Promise<VaultKeyEnvelopeV2> {
  ensureCryptoAvailable();
  validateVaultAccountId(accountId);

  validateCredentialId(existingCredentialId);
  validateCredentialId(newCredentialId);
  validateVaultEnvelopeV2(accountId, envelope);

  if (existingCredentialId === newCredentialId) {
    throw new Error(
      'This passkey is already associated with the Vault.'
    );
  }

  if (
    envelope.wraps.some(
      (wrap) => wrap.credentialId === newCredentialId
    )
  ) {
    throw new Error(
      'This passkey already has a Vault key wrap.'
    );
  }

  if (envelope.wraps.length >= 50) {
    throw new Error(
      'The Vault has reached its passkey limit.'
    );
  }

  if (
    !(newPrfSalt instanceof Uint8Array) ||
    newPrfSalt.length !== 32
  ) {
    throw new Error(
      'A valid 32-byte Vault PRF salt is required.'
    );
  }

  if (
    !(newPrfResult instanceof Uint8Array) ||
    newPrfResult.length !== 32
  ) {
    throw new Error(
      'A valid 32-byte passkey PRF result is required.'
    );
  }

  let rawVaultKey: Uint8Array | null = null;

  try {
    rawVaultKey = await unwrapVaultKeyBytesV2(
      accountId,
      existingPrfResult,
      existingCredentialId,
      envelope
    );

    const newWrap = await createPasskeyWrap(
      accountId,
      rawVaultKey,
      newPrfResult,
      newCredentialId,
      envelope.keyId,
      newPrfSalt
    );

    const updatedEnvelope: VaultKeyEnvelopeV2 = {
      ...envelope,
      wraps: [
        ...envelope.wraps,
        newWrap,
      ],
    };

    validateVaultEnvelopeV2(
      accountId,
      updatedEnvelope
    );

    return updatedEnvelope;
  } finally {
    rawVaultKey?.fill(0);
  }
}

/**
 * Remove a passkey wrap from a V2 envelope.
 *
 * accountId must come from the authenticated OFA session.
 *
 * This function refuses to remove the last wrap.
 */
export function removeVaultPasskeyWrapV2(
  accountId: string,
  credentialId: string,
  envelope: VaultKeyEnvelopeV2
): VaultKeyEnvelopeV2 {
  validateVaultAccountId(accountId);
  validateCredentialId(credentialId);
  validateVaultEnvelopeV2(accountId, envelope);

  const remainingWraps = envelope.wraps.filter(
    (wrap) => wrap.credentialId !== credentialId
  );

  if (remainingWraps.length === envelope.wraps.length) {
    throw new Error(
      'The specified passkey wrap was not found.'
    );
  }

  if (remainingWraps.length === 0) {
    throw new Error(
      'The last Vault passkey cannot be removed.'
    );
  }

  const updatedEnvelope: VaultKeyEnvelopeV2 = {
    ...envelope,
    wraps: remainingWraps,
  };

  validateVaultEnvelopeV2(accountId, updatedEnvelope);

  return updatedEnvelope;
}

/**
 * Encrypt a credential or other JSON-compatible Vault record.
 *
 * Record encryption remains V1 and is independent of key wrapping.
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
      toArrayBuffer(plaintext)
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
 * Authenticate and decrypt an encrypted Vault record.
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