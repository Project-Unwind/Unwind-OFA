import assert from 'node:assert/strict';

import {
  createVault,
  unlockVault,
  createVaultV2,
  unlockVaultV2,
  validateVaultEnvelopeV2,
  encryptVaultRecord,
  decryptVaultRecord,
} from '../src/lib/vault/crypto.ts';

const masterPassword = 'Test-Master-Password-2026!';
const wrongPassword = 'Incorrect-Password-2026!';

const credential = {
  title: 'Test Account',
  username: 'test@example.com',
  password: 'Example-Secret-123!',
  website: 'https://example.com',
};

const context = 'test-record-001';

// --------------------------------------------------
// V1 regression tests
// --------------------------------------------------

console.log('\n--- Vault V1 compatibility tests ---');

console.log('1. Creating V1 vault...');

const created = await createVault(masterPassword);

assert.ok(created.vaultKey);
assert.equal(created.keyEnvelope.version, 1);

console.log('   PASS: V1 vault created');

console.log('2. Unlocking V1 with correct password...');

const unlockedKey = await unlockVault(
  masterPassword,
  created.keyEnvelope
);

assert.ok(unlockedKey);

console.log('   PASS: Correct password accepted');

console.log('3. Rejecting incorrect V1 password...');

await assert.rejects(
  () => unlockVault(wrongPassword, created.keyEnvelope)
);

console.log('   PASS: Incorrect password rejected');

console.log('4. Testing V1 record encryption and decryption...');

const encrypted = await encryptVaultRecord(
  unlockedKey,
  credential,
  context
);

const decrypted = await decryptVaultRecord(
  unlockedKey,
  encrypted,
  context
);

assert.deepEqual(decrypted, credential);

console.log('   PASS: V1 credential round-trip successful');

console.log('5. Rejecting modified V1 ciphertext...');

const tamperedRecord = {
  ...encrypted,
  ciphertext:
    (encrypted.ciphertext[0] === 'A' ? 'B' : 'A') +
    encrypted.ciphertext.slice(1),
};

await assert.rejects(
  () => decryptVaultRecord(
    unlockedKey,
    tamperedRecord,
    context
  )
);

console.log('   PASS: Modified V1 ciphertext rejected');

console.log('6. Rejecting a different V1 record context...');

await assert.rejects(
  () => decryptVaultRecord(
    unlockedKey,
    encrypted,
    'different-record-002'
  )
);

console.log('   PASS: Different V1 context rejected');

console.log('7. Rejecting unsupported V1 KDF parameters...');

const invalidV1Envelope = {
  ...created.keyEnvelope,
  kdf: {
    ...created.keyEnvelope.kdf,
    memorySize: 1,
  },
};

await assert.rejects(
  () => unlockVault(masterPassword, invalidV1Envelope)
);

console.log('   PASS: Invalid V1 KDF parameters rejected');

// --------------------------------------------------
// V2 passkey PRF tests
// --------------------------------------------------

console.log('\n--- Vault V2 passkey PRF tests ---');

console.log('8. Creating V2 vault with a 32-byte PRF result...');

const prfResult = crypto.getRandomValues(
  new Uint8Array(32)
);

const createdV2 = await createVaultV2(prfResult);

assert.ok(createdV2.vaultKey);
assert.equal(createdV2.keyEnvelope.version, 2);
assert.equal(createdV2.keyEnvelope.kdf.algorithm, 'HKDF-SHA-256');
assert.equal(createdV2.keyEnvelope.wrapping.algorithm, 'AES-256-GCM');
assert.equal(createdV2.keyEnvelope.keyId.length, 22);

console.log('   PASS: V2 vault created');

console.log('9. Unlocking V2 with the same PRF result...');

const unlockedV2Key = await unlockVaultV2(
  prfResult,
  createdV2.keyEnvelope
);

assert.ok(unlockedV2Key);

console.log('   PASS: Correct PRF result accepted');

console.log('10. Rejecting a different PRF result...');

const wrongPrfResult = crypto.getRandomValues(
  new Uint8Array(32)
);

await assert.rejects(
  () => unlockVaultV2(
    wrongPrfResult,
    createdV2.keyEnvelope
  )
);

console.log('   PASS: Different PRF result rejected');

console.log('11. Testing record encryption with the V2 vault key...');

const encryptedV2Record = await encryptVaultRecord(
  unlockedV2Key,
  credential,
  context
);

const decryptedV2Record = await decryptVaultRecord(
  unlockedV2Key,
  encryptedV2Record,
  context
);

assert.deepEqual(decryptedV2Record, credential);

console.log('   PASS: V2 vault key successfully encrypts and decrypts records');

console.log('12. Rejecting modified V2 key ciphertext...');

const tamperedV2Envelope = {
  ...createdV2.keyEnvelope,
  wrapping: {
    ...createdV2.keyEnvelope.wrapping,
    ciphertext:
      (createdV2.keyEnvelope.wrapping.ciphertext[0] === 'A'
        ? 'B'
        : 'A') +
      createdV2.keyEnvelope.wrapping.ciphertext.slice(1),
  },
};

await assert.rejects(
  () => unlockVaultV2(
    prfResult,
    tamperedV2Envelope
  )
);

console.log('   PASS: Modified V2 ciphertext rejected');

console.log('13. Rejecting a modified V2 key identifier...');

const changedKeyIdEnvelope = {
  ...createdV2.keyEnvelope,
  keyId:
    (createdV2.keyEnvelope.keyId[0] === 'A' ? 'B' : 'A') +
    createdV2.keyEnvelope.keyId.slice(1),
};

await assert.rejects(
  () => unlockVaultV2(
    prfResult,
    changedKeyIdEnvelope
  )
);

console.log('   PASS: Modified key identifier rejected');

console.log('14. Rejecting unsupported V2 KDF parameters...');

const invalidV2Envelope = {
  ...createdV2.keyEnvelope,
  kdf: {
    ...createdV2.keyEnvelope.kdf,
    algorithm: 'UNSUPPORTED-KDF',
  },
};

assert.throws(
  () => validateVaultEnvelopeV2(invalidV2Envelope)
);

await assert.rejects(
  () => unlockVaultV2(
    prfResult,
    invalidV2Envelope
  )
);

console.log('   PASS: Unsupported V2 KDF rejected');

console.log('15. Rejecting an invalid-length PRF result...');

await assert.rejects(
  () => createVaultV2(new Uint8Array(16))
);

console.log('   PASS: Invalid PRF length rejected');

// Best-effort cleanup of test PRF material.
prfResult.fill(0);
wrongPrfResult.fill(0);

console.log('\nAll 15 Vault crypto tests passed.');