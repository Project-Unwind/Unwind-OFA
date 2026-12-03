import assert from 'node:assert/strict';

import {
  createVault,
  unlockVault,
  createVaultV2,
  unlockVaultV2,
  generateVaultPrfSalt,
  addVaultPasskeyWrapV2,
  removeVaultPasskeyWrapV2,
  validateVaultEnvelopeV2,
  encryptVaultRecord,
  decryptVaultRecord,
} from '../src/lib/vault/crypto.ts';

const masterPassword = 'Test-Master-Password-2026!';
const wrongPassword = 'Incorrect-Password-2026!';

const testAccountId = 'test-ofa-account-001';
const differentAccountId = 'different-ofa-account-001';

const credential = {
  title: 'Test Account',
  username: 'test@example.com',
  password: 'Example-Secret-123!',
  website: 'https://example.com',
};

const context = 'test-record-001';

const credentialId1 = 'test-passkey-credential-001';
const credentialId2 = 'test-passkey-credential-002';

// Keep test secrets available for cleanup.
const testSecrets = [];

function randomPrfResult() {
  const result = crypto.getRandomValues(
    new Uint8Array(32)
  );

  testSecrets.push(result);
  return result;
}

function randomSalt() {
  const result = generateVaultPrfSalt();
  testSecrets.push(result);
  return result;
}

function tamperBase64Url(value) {
  return (
    (value[0] === 'A' ? 'B' : 'A') +
    value.slice(1)
  );
}

try {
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
    () => unlockVault(
      wrongPassword,
      created.keyEnvelope
    )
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
    ciphertext: tamperBase64Url(
      encrypted.ciphertext
    ),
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
    () => unlockVault(
      masterPassword,
      invalidV1Envelope
    )
  );

  console.log('   PASS: Invalid V1 KDF parameters rejected');

  // --------------------------------------------------
  // V2 multi-passkey tests
  // --------------------------------------------------

  console.log('\n--- Vault V2 multi-passkey tests ---');

  console.log('8. Generating first passkey PRF and salt...');

  const prfResult1 = randomPrfResult();
  const salt1 = randomSalt();

  assert.equal(prfResult1.length, 32);
  assert.equal(salt1.length, 32);

  console.log('   PASS: First PRF result and salt generated');

  console.log('9. Creating V2 vault with first passkey...');

  const createdV2 = await createVaultV2(
    testAccountId,
    prfResult1,
    credentialId1,
    salt1
  );

  assert.ok(createdV2.vaultKey);
  assert.equal(createdV2.keyEnvelope.version, 2);
  assert.equal(createdV2.keyEnvelope.wraps.length, 1);
  assert.equal(
    createdV2.keyEnvelope.wraps[0].credentialId,
    credentialId1
  );

  console.log('   PASS: V2 vault created with first passkey');

  console.log('10. Validating V2 envelope...');

  assert.doesNotThrow(
    () => validateVaultEnvelopeV2(
      testAccountId,
      createdV2.keyEnvelope
    )
  );

  console.log('   PASS: V2 envelope validated');

  console.log('11. Unlocking V2 with first passkey...');

  const unlockedV2Key1 = await unlockVaultV2(
    testAccountId,
    prfResult1,
    credentialId1,
    createdV2.keyEnvelope
  );

  assert.ok(unlockedV2Key1);

  console.log('   PASS: First passkey unlocked Vault');

  console.log('12. Rejecting an incorrect PRF result...');

  const wrongPrfResult = randomPrfResult();

  await assert.rejects(
    () => unlockVaultV2(
      testAccountId,
      wrongPrfResult,
      credentialId1,
      createdV2.keyEnvelope
    )
  );

  console.log('   PASS: Incorrect PRF result rejected');

  console.log('13. Rejecting an unregistered credential ID...');

  await assert.rejects(
    () => unlockVaultV2(
      testAccountId,
      prfResult1,
      'unknown-passkey-credential',
      createdV2.keyEnvelope
    )
  );

  console.log('   PASS: Unknown credential rejected');

  console.log('14. Testing V2 record encryption and decryption...');

  const encryptedV2Record = await encryptVaultRecord(
    unlockedV2Key1,
    credential,
    context
  );

  const decryptedV2Record = await decryptVaultRecord(
    unlockedV2Key1,
    encryptedV2Record,
    context
  );

  assert.deepEqual(decryptedV2Record, credential);

  console.log('   PASS: V2 credential round-trip successful');

  console.log('15. Generating second passkey PRF and salt...');

  const prfResult2 = randomPrfResult();
  const salt2 = randomSalt();

  console.log('   PASS: Second PRF result and salt generated');

  console.log('16. Adding a second passkey to the V2 vault...');

  const updatedEnvelope = await addVaultPasskeyWrapV2(
    testAccountId,
    prfResult1,
    credentialId1,
    prfResult2,
    credentialId2,
    salt2,
    createdV2.keyEnvelope
  );

  assert.equal(updatedEnvelope.version, 2);
  assert.equal(updatedEnvelope.wraps.length, 2);

  assert.ok(
    updatedEnvelope.wraps.some(
      (wrap) => wrap.credentialId === credentialId1
    )
  );

  assert.ok(
    updatedEnvelope.wraps.some(
      (wrap) => wrap.credentialId === credentialId2
    )
  );

  console.log('   PASS: Second passkey added');

  console.log('17. Validating the multi-passkey envelope...');

  assert.doesNotThrow(
    () => validateVaultEnvelopeV2(
      testAccountId,
      updatedEnvelope
    )
  );

  console.log('   PASS: Multi-passkey envelope validated');

  console.log('18. Unlocking with the original passkey...');

  const unlockedAfterAddition1 = await unlockVaultV2(
    testAccountId,
    prfResult1,
    credentialId1,
    updatedEnvelope
  );

  assert.ok(unlockedAfterAddition1);

  console.log('   PASS: Original passkey still works');

  console.log('19. Unlocking with the second passkey...');

  const unlockedAfterAddition2 = await unlockVaultV2(
    testAccountId,
    prfResult2,
    credentialId2,
    updatedEnvelope
  );

  assert.ok(unlockedAfterAddition2);

  console.log('   PASS: Second passkey unlocks the same Vault');

  console.log('20. Confirming both passkeys unlock the same VEK...');

  const recordFromSecondPasskey = await decryptVaultRecord(
    unlockedAfterAddition2,
    encryptedV2Record,
    context
  );

  assert.deepEqual(
    recordFromSecondPasskey,
    credential
  );

  console.log('   PASS: Both passkeys access the same encrypted records');

  console.log('21. Rejecting duplicate passkey addition...');

  await assert.rejects(
    () => addVaultPasskeyWrapV2(
      testAccountId,
      prfResult1,
      credentialId1,
      prfResult2,
      credentialId2,
      salt2,
      updatedEnvelope
    )
  );

  console.log('   PASS: Duplicate passkey rejected');

  console.log('22. Rejecting an incorrect existing passkey...');

  await assert.rejects(
    () => addVaultPasskeyWrapV2(
      testAccountId,
      wrongPrfResult,
      credentialId1,
      prfResult2,
      'test-passkey-credential-003',
      randomSalt(),
      updatedEnvelope
    )
  );

  console.log('   PASS: Incorrect existing PRF rejected');

  console.log('23. Rejecting modified second-passkey ciphertext...');

  const tamperedEnvelope = {
    ...updatedEnvelope,
    wraps: updatedEnvelope.wraps.map((wrap) => {
      if (wrap.credentialId !== credentialId2) {
        return wrap;
      }

      return {
        ...wrap,
        wrapping: {
          ...wrap.wrapping,
          ciphertext: tamperBase64Url(
            wrap.wrapping.ciphertext
          ),
        },
      };
    }),
  };

  await assert.rejects(
    () => unlockVaultV2(
      testAccountId,
      prfResult2,
      credentialId2,
      tamperedEnvelope
    )
  );

  console.log('   PASS: Modified passkey ciphertext rejected');

  console.log('24. Rejecting a modified Vault key identifier...');

  const changedKeyIdEnvelope = {
    ...updatedEnvelope,
    keyId: tamperBase64Url(
      updatedEnvelope.keyId
    ),
  };

  await assert.rejects(
    () => unlockVaultV2(
      testAccountId,
      prfResult1,
      credentialId1,
      changedKeyIdEnvelope
    )
  );

  console.log('   PASS: Modified key identifier rejected');

  console.log('25. Rejecting duplicate credential wraps...');

  const duplicateWrapEnvelope = {
    ...updatedEnvelope,
    wraps: [
      ...updatedEnvelope.wraps,
      updatedEnvelope.wraps[0],
    ],
  };

  assert.throws(
    () => validateVaultEnvelopeV2(
      testAccountId,
      duplicateWrapEnvelope
    )
  );

  console.log('   PASS: Duplicate wraps rejected');

  console.log('26. Rejecting unsupported V2 KDF parameters...');

  const invalidV2Envelope = {
    ...updatedEnvelope,
    wraps: updatedEnvelope.wraps.map((wrap, index) => {
      if (index !== 0) {
        return wrap;
      }

      return {
        ...wrap,
        kdf: {
          ...wrap.kdf,
          algorithm: 'UNSUPPORTED-KDF',
        },
      };
    }),
  };

  assert.throws(
    () => validateVaultEnvelopeV2(
      testAccountId,
      invalidV2Envelope
    )
  );

  await assert.rejects(
    () => unlockVaultV2(
      testAccountId,
      prfResult1,
      credentialId1,
      invalidV2Envelope
    )
  );

  console.log('   PASS: Unsupported V2 KDF rejected');

  console.log('27. Rejecting an invalid-length PRF result...');

  await assert.rejects(
    () => createVaultV2(
      testAccountId,
      new Uint8Array(16),
      credentialId1,
      salt1
    )
  );

  console.log('   PASS: Invalid PRF length rejected');

  console.log('28. Rejecting an invalid-length PRF salt...');

  await assert.rejects(
    () => createVaultV2(
      testAccountId,
      prfResult1,
      credentialId1,
      new Uint8Array(16)
    )
  );

  console.log('   PASS: Invalid PRF salt rejected');

  console.log('29. Removing one passkey while preserving the other...');

  const envelopeWithoutFirst = removeVaultPasskeyWrapV2(
    testAccountId,
    credentialId1,
    updatedEnvelope
  );

  assert.equal(envelopeWithoutFirst.wraps.length, 1);
  assert.equal(
    envelopeWithoutFirst.wraps[0].credentialId,
    credentialId2
  );

  const unlockedWithRemainingPasskey = await unlockVaultV2(
    testAccountId,
    prfResult2,
    credentialId2,
    envelopeWithoutFirst
  );

  assert.ok(unlockedWithRemainingPasskey);

  console.log('   PASS: Remaining passkey still unlocks Vault');

  console.log('30. Rejecting removal of the final passkey...');

  assert.throws(
    () => removeVaultPasskeyWrapV2(
      testAccountId,
      credentialId2,
      envelopeWithoutFirst
    )
  );

  console.log('   PASS: Final passkey cannot be removed');

  console.log('31. Rejecting removal of an unknown passkey...');

  assert.throws(
    () => removeVaultPasskeyWrapV2(
      testAccountId,
      'unknown-passkey-credential',
      updatedEnvelope
    )
  );

  console.log('   PASS: Unknown passkey removal rejected');

  console.log('32. Confirming V2 records remain decryptable...');

  const finalDecryptedRecord = await decryptVaultRecord(
    unlockedWithRemainingPasskey,
    encryptedV2Record,
    context
  );

  assert.deepEqual(finalDecryptedRecord, credential);

  console.log('   PASS: Existing records remain accessible');

  // --------------------------------------------------
  // V2 account-binding security tests
  // --------------------------------------------------

  console.log('\n--- Vault V2 account-binding security tests ---');

  console.log('33. Rejecting envelope validation for another account...');

  assert.throws(
    () => validateVaultEnvelopeV2(
      differentAccountId,
      createdV2.keyEnvelope
    )
  );

  console.log('   PASS: Another account cannot validate this envelope');

  console.log('34. Rejecting unlock from another OFA account...');

  await assert.rejects(
    () => unlockVaultV2(
      differentAccountId,
      prfResult1,
      credentialId1,
      createdV2.keyEnvelope
    )
  );

  console.log('   PASS: Another account cannot unlock this Vault');

  console.log('35. Rejecting passkey addition from another account...');

  await assert.rejects(
    () => addVaultPasskeyWrapV2(
      differentAccountId,
      prfResult1,
      credentialId1,
      prfResult2,
      'test-passkey-credential-003',
      randomSalt(),
      createdV2.keyEnvelope
    )
  );

  console.log('   PASS: Another account cannot add a passkey');

  console.log('36. Rejecting an empty account identifier...');

  await assert.rejects(
    () => createVaultV2(
      ' ',
      prfResult1,
      credentialId1,
      salt1
    )
  );

  console.log('   PASS: Empty account identifier rejected');

  console.log('\nAll 36 Vault crypto tests passed.');
} finally {
  // Best-effort cleanup of test PRF and salt material.
  for (const secret of testSecrets) {
    secret.fill(0);
  }
}