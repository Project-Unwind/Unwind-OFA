import assert from 'node:assert/strict';

import {
  createVault,
  unlockVault,
  encryptVaultRecord,
  decryptVaultRecord,
} from '../src/lib/vault/crypto.ts';

const masterPassword = 'Test-Master-Password-2026!';
const wrongPassword = 'Incorrect-Password-2026!';

console.log('1. Creating vault...');

const created = await createVault(masterPassword);

assert.ok(created.vaultKey);
assert.equal(created.keyEnvelope.version, 1);

console.log('   PASS: Vault created');

console.log('2. Unlocking with correct password...');

const unlockedKey = await unlockVault(
  masterPassword,
  created.keyEnvelope
);

assert.ok(unlockedKey);

console.log('   PASS: Correct password accepted');

console.log('3. Rejecting incorrect password...');

await assert.rejects(
  () => unlockVault(wrongPassword, created.keyEnvelope)
);

console.log('   PASS: Incorrect password rejected');

console.log('4. Testing credential encryption and decryption...');

const credential = {
  title: 'Test Account',
  username: 'test@example.com',
  password: 'Example-Secret-123!',
  website: 'https://example.com',
};

const context = 'test-record-001';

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

console.log('   PASS: Credential round-trip successful');

console.log('5. Rejecting modified ciphertext...');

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

console.log('   PASS: Modified ciphertext rejected');

console.log('6. Rejecting a different record context...');

await assert.rejects(
  () => decryptVaultRecord(
    unlockedKey,
    encrypted,
    'different-record-002'
  )
);

console.log('   PASS: Different context rejected');

console.log('7. Rejecting unsupported KDF parameters...');

const invalidEnvelope = {
  ...created.keyEnvelope,
  kdf: {
    ...created.keyEnvelope.kdf,
    memorySize: 1,
  },
};

await assert.rejects(
  () => unlockVault(masterPassword, invalidEnvelope)
);

console.log('   PASS: Invalid KDF parameters rejected');

console.log('\nAll 7 Vault crypto smoke tests passed.');