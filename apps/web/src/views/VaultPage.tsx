'use client';

import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
} from 'react';
import { startAuthentication } from '@simplewebauthn/browser';
import {
  AlertCircle,
  CheckCircle2,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  LockKeyhole,
  Plus,
  Save,
  ShieldCheck,
  UnlockKeyhole,
} from 'lucide-react';

import { useAuth } from '../context/AuthContext';
import {
  createVaultV2,
  decryptVaultRecord,
  encryptVaultRecord,
  generateVaultPrfSalt,
  getVaultPasskeyPrfSaltV2,
  unlockVaultV2,
  type EncryptedVaultRecord,
  type VaultKeyEnvelopeV2,
} from '../lib/vault/crypto';

import './VaultPage.css';

type VaultStatus =
  | 'loading'
  | 'not-created'
  | 'locked'
  | 'unlocked'
  | 'legacy';

type VaultScope = 'vault_create' | 'vault_write' | 'vault_read';

interface Passkey {
  credentialId: string;
  label: string | null;
  deviceType: string | null;
  backedUp: boolean;
  transports: string[];
  aaguid: string | null;
  createdAt: string;
  lastUsedAt: string | null;
}

interface VaultRecord {
  id: string;
  encryptedRecord: EncryptedVaultRecord;
  createdAt: string;
  updatedAt: string;
}

interface CredentialData {
  website: string;
  username: string;
  password: string;
  notes: string;
}

interface DecryptedCredential extends CredentialData {
  id: string;
  updatedAt: string;
}

interface ApiResult {
  success?: boolean;
  message?: string;
  [key: string]: unknown;
}

interface AuthorizationResult {
  authorizationToken: string;
  credentialId: string;
}

const EMPTY_CREDENTIAL: CredentialData = {
  website: '',
  username: '',
  password: '',
  notes: '',
};

function getPrfResultBytes(value: unknown): Uint8Array | null {
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }

  if (ArrayBuffer.isView(value)) {
    const view = value as ArrayBufferView;
    const source = new Uint8Array(
      view.buffer,
      view.byteOffset,
      view.byteLength
    );

    const copy = new Uint8Array(source.byteLength);
    copy.set(source);
    return copy;
  }

  return null;
}

function isVaultV2Envelope(
  value: unknown
): value is VaultKeyEnvelopeV2 {
  if (!value || typeof value !== 'object') {
    return false;
  }

  const envelope = value as Partial<VaultKeyEnvelopeV2>;

  return (
    envelope.version === 2 &&
    typeof envelope.keyId === 'string' &&
    Array.isArray(envelope.wraps)
  );
}

function getFriendlyError(error: unknown): string {
  if (error instanceof Error) {
    if (error.name === 'NotAllowedError') {
      return 'Passkey authentication was cancelled or was not completed.';
    }

    if (error.name === 'NotSupportedError') {
      return 'This browser or passkey does not support the required security feature.';
    }

    return error.message;
  }

  return 'Something went wrong. Please try again.';
}

function createRecordId(): string {
  return crypto.randomUUID();
}

export default function VaultPage() {
  const { user } = useAuth();
  const accountId = user?.id;

  const [status, setStatus] = useState<VaultStatus>('loading');
  const [envelope, setEnvelope] =
    useState<VaultKeyEnvelopeV2 | null>(null);

  const [passkeys, setPasskeys] = useState<Passkey[]>([]);
  const [selectedCredentialId, setSelectedCredentialId] =
    useState('');

  const [credentials, setCredentials] =
    useState<DecryptedCredential[]>([]);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  const [showEditor, setShowEditor] = useState(false);
  const [formData, setFormData] =
    useState<CredentialData>(EMPTY_CREDENTIAL);

  const [visiblePasswordId, setVisiblePasswordId] =
    useState<string | null>(null);

  const [revealedPasswords, setRevealedPasswords] =
    useState<Record<string, string>>({});

  const vaultKeyRef = useRef<CryptoKey | null>(null);
  const revealTimerRef = useRef<ReturnType<typeof setTimeout> | null>(
    null
  );

  const clearRevealedPasswords = useCallback(() => {
    if (revealTimerRef.current) {
      clearTimeout(revealTimerRef.current);
      revealTimerRef.current = null;
    }

    setRevealedPasswords({});
    setVisiblePasswordId(null);
  }, []);

  const lockVault = useCallback(() => {
    vaultKeyRef.current = null;
    setCredentials([]);
    clearRevealedPasswords();
    setShowEditor(false);
    setFormData(EMPTY_CREDENTIAL);

    if (envelope) {
      setStatus('locked');
    }
  }, [clearRevealedPasswords, envelope]);

  useEffect(() => {
    return () => {
      vaultKeyRef.current = null;

      if (revealTimerRef.current) {
        clearTimeout(revealTimerRef.current);
      }
    };
  }, []);

  const apiRequest = useCallback(
    async <T,>(
      url: string,
      options: RequestInit = {}
    ): Promise<T> => {
      const response = await fetch(url, {
        ...options,
        credentials: 'include',
        cache: 'no-store',
        headers: {
          'Content-Type': 'application/json',
          ...options.headers,
        },
      });

      const data = await response.json().catch(() => ({}));

      if (!response.ok) {
        const result = data as ApiResult;

        throw new Error(
          result.message ||
            `Request failed with status ${response.status}.`
        );
      }

      return data as T;
    },
    []
  );

  const loadPasskeys = useCallback(async (): Promise<Passkey[]> => {
    const data = await apiRequest<{
      success: boolean;
      passkeys?: Passkey[];
    }>('/api/auth/passkeys');

    if (!data.success || !Array.isArray(data.passkeys)) {
      throw new Error('Unable to load your registered passkeys.');
    }

    setPasskeys(data.passkeys);
    return data.passkeys;
  }, [apiRequest]);

  const loadVault = useCallback(async () => {
    if (!accountId) {
      setStatus('loading');
      return;
    }

    setStatus('loading');
    setError('');

    try {
      const [vaultResponse, loadedPasskeys] = await Promise.all([
        fetch('/api/vault', {
          credentials: 'include',
          cache: 'no-store',
        }),
        loadPasskeys(),
      ]);

      if (vaultResponse.status === 404) {
        setEnvelope(null);
        setStatus('not-created');
        return;
      }

      const data = await vaultResponse.json();

      if (!vaultResponse.ok || !data?.success) {
        throw new Error(
          data?.message || 'Unable to load your Vault.'
        );
      }

      const receivedEnvelope = data.vault?.keyEnvelope;

      if (
        receivedEnvelope &&
        typeof receivedEnvelope === 'object' &&
        'version' in receivedEnvelope &&
        receivedEnvelope.version === 1
      ) {
        setEnvelope(null);
        setStatus('legacy');
        return;
      }

      if (!isVaultV2Envelope(receivedEnvelope)) {
        throw new Error('The Vault encryption envelope is invalid.');
      }

      setEnvelope(receivedEnvelope);
      setStatus('locked');

      const available = receivedEnvelope.wraps.find((wrap) =>
        loadedPasskeys.some(
          (passkey) =>
            passkey.credentialId === wrap.credentialId
        )
      );

      if (available) {
        setSelectedCredentialId(available.credentialId);
      } else if (receivedEnvelope.wraps.length > 0) {
        setSelectedCredentialId(
          receivedEnvelope.wraps[0].credentialId
        );
      } else {
        setSelectedCredentialId('');
      }
    } catch (loadError) {
      setError(getFriendlyError(loadError));
      setStatus('locked');
    }
  }, [accountId, loadPasskeys]);

  useEffect(() => {
    void loadVault();
  }, [loadVault]);

  const authorize = useCallback(
    async (
      scope: VaultScope,
      credentialId?: string,
      prfSalt?: Uint8Array
    ): Promise<{
      authorization: AuthorizationResult;
      prfResult?: Uint8Array;
    }> => {
      const optionsBody: Record<string, string> = { scope };

      if (credentialId) {
        optionsBody.credentialId = credentialId;
      }

      const optionsData = await apiRequest<{
        success: boolean;
        challengeId: string;
        options: Record<string, unknown>;
      }>('/api/auth/vault/passkey/access/options', {
        method: 'POST',
        body: JSON.stringify(optionsBody),
      });

      if (
        !optionsData.success ||
        !optionsData.challengeId ||
        !optionsData.options
      ) {
        throw new Error('Unable to start passkey authorization.');
      }

      const publicKeyOptions =
        optionsData.options as unknown as Parameters<
          typeof startAuthentication
        >[0]['optionsJSON'];

      let authenticationResponse: Awaited<
        ReturnType<typeof startAuthentication>
      >;

      if (prfSalt) {
        const saltBuffer = prfSalt.slice().buffer as ArrayBuffer;

        authenticationResponse = await startAuthentication({
          optionsJSON: {
            ...publicKeyOptions,
            extensions: {
              ...(publicKeyOptions.extensions || {}),
              prf: {
                eval: {
                  first: saltBuffer,
                },
              },
            },
          },
        });
      } else {
        authenticationResponse = await startAuthentication({
          optionsJSON: publicKeyOptions,
        });
      }

      let prfResult: Uint8Array | undefined;

      if (prfSalt) {
        const extensions =
          authenticationResponse.clientExtensionResults as
            | {
                prf?: {
                  results?: {
                    first?: unknown;
                  };
                };
              }
            | undefined;

        const extracted = getPrfResultBytes(
          extensions?.prf?.results?.first
        );

        if (!extracted || extracted.length !== 32) {
          extracted?.fill(0);

          throw new Error(
            'This passkey did not return a valid 32-byte PRF result. Try another passkey or browser.'
          );
        }

        prfResult = extracted;
      }

      try {
        const {
          prf: _prfResults,
          ...safeExtensionResults
        } = authenticationResponse.clientExtensionResults || {};

        const safeResponse = {
          ...authenticationResponse,
          clientExtensionResults: safeExtensionResults,
        };

        const verified = await apiRequest<{
          success: boolean;
          authorizationToken: string;
          credentialId: string;
          scope: VaultScope;
        }>('/api/auth/vault/passkey/access/verify', {
          method: 'POST',
          body: JSON.stringify({
            challengeId: optionsData.challengeId,
            scope,
            response: safeResponse,
          }),
        });

        if (
          !verified.success ||
          !verified.authorizationToken ||
          !verified.credentialId
        ) {
          throw new Error(
            'Passkey authorization could not be verified.'
          );
        }

        if (
          credentialId &&
          verified.credentialId !== credentialId
        ) {
          throw new Error(
            'The authenticated passkey did not match the selected Vault passkey.'
          );
        }

        return {
          authorization: {
            authorizationToken: verified.authorizationToken,
            credentialId: verified.credentialId,
          },
          prfResult,
        };
      } catch (verificationError) {
        prfResult?.fill(0);
        throw verificationError;
      }
    },
    [apiRequest]
  );

  const handleCreateVault = async () => {
    if (!accountId) {
      setError('Your OFA account session is not ready.');
      return;
    }

    setBusy(true);
    setError('');
    setMessage('');

    const prfSalt = generateVaultPrfSalt();
    let prfResult: Uint8Array | undefined;

    try {
      const result = await authorize(
        'vault_create',
        undefined,
        prfSalt
      );

      prfResult = result.prfResult;

      if (!prfResult) {
        throw new Error('The passkey did not provide a PRF result.');
      }

      const created = await createVaultV2(
        accountId,
        prfResult,
        result.authorization.credentialId,
        prfSalt
      );

      const keyEnvelope = created.keyEnvelope;
      const vaultKey = created.vaultKey;

      if (
        !keyEnvelope.wraps.some(
          (wrap) =>
            wrap.credentialId === result.authorization.credentialId
        )
      ) {
        throw new Error(
          'The authorizing passkey is missing from the new Vault.'
        );
      }

      await apiRequest('/api/vault', {
        method: 'POST',
        body: JSON.stringify({
          keyEnvelope,
          authorizationToken:
            result.authorization.authorizationToken,
          credentialId: result.authorization.credentialId,
        }),
      });

      vaultKeyRef.current = vaultKey;
      setEnvelope(keyEnvelope);
      setSelectedCredentialId(result.authorization.credentialId);
      setStatus('unlocked');
      setMessage('Your encrypted Vault has been created.');
      setCredentials([]);
    } catch (createError) {
      setError(getFriendlyError(createError));
    } finally {
      prfResult?.fill(0);
      prfSalt.fill(0);
      setBusy(false);
    }
  };

  const loadEncryptedRecords = useCallback(
    async (
      authorization: AuthorizationResult
    ): Promise<VaultRecord[]> => {
      const data = await apiRequest<{
        success: boolean;
        records: VaultRecord[];
        total: number;
        hasMore: boolean;
      }>('/api/vault/records', {
        method: 'GET',
        headers: {
          'x-vault-authorization':
            authorization.authorizationToken,
          'x-vault-credential-id':
            authorization.credentialId,
        },
      });

      if (!data.success || !Array.isArray(data.records)) {
        throw new Error('Unable to retrieve encrypted Vault records.');
      }

      if (data.hasMore) {
        throw new Error(
          'Your Vault contains more than 100 records. Pagination must be enabled before loading all records.'
        );
      }

      return data.records;
    },
    [apiRequest]
  );

  const decryptRecords = useCallback(
    async (
      vaultKey: CryptoKey,
      encryptedRecords: VaultRecord[]
    ): Promise<DecryptedCredential[]> => {
      const decrypted: DecryptedCredential[] = [];

      for (const record of encryptedRecords) {
        const value = await decryptVaultRecord<CredentialData>(
          vaultKey,
          record.encryptedRecord,
          record.id
        );

        if (
          !value ||
          typeof value.website !== 'string' ||
          typeof value.username !== 'string' ||
          typeof value.password !== 'string' ||
          typeof value.notes !== 'string'
        ) {
          throw new Error(
            'A Vault record could not be decrypted safely.'
          );
        }

        decrypted.push({
          id: record.id,
          website: value.website,
          username: value.username,
          password: value.password,
          notes: value.notes,
          updatedAt: record.updatedAt,
        });
      }

      return decrypted;
    },
    []
  );

  const handleUnlockVault = async () => {
    if (!accountId || !envelope || !selectedCredentialId) {
      setError('Select a passkey linked to this Vault.');
      return;
    }

    setBusy(true);
    setError('');
    setMessage('');

    let prfResult: Uint8Array | undefined;
    let prfSalt: Uint8Array | undefined;

    try {
      prfSalt = getVaultPasskeyPrfSaltV2(
        accountId,
        selectedCredentialId,
        envelope
      );

      const result = await authorize(
        'vault_read',
        selectedCredentialId,
        prfSalt
      );

      prfResult = result.prfResult;

      if (!prfResult) {
        throw new Error('The passkey did not provide a PRF result.');
      }

      const temporaryVaultKey = await unlockVaultV2(
        accountId,
        prfResult,
        selectedCredentialId,
        envelope
      );

      const encryptedRecords = await loadEncryptedRecords(
        result.authorization
      );

      const decrypted = await decryptRecords(
        temporaryVaultKey,
        encryptedRecords
      );

      vaultKeyRef.current = temporaryVaultKey;
      setCredentials(decrypted);
      setStatus('unlocked');
      setMessage('Your Vault is unlocked.');
    } catch (unlockError) {
      vaultKeyRef.current = null;
      setCredentials([]);
      setError(getFriendlyError(unlockError));
    } finally {
      prfResult?.fill(0);
      prfSalt?.fill(0);
      setBusy(false);
    }
  };

  const openNewCredential = () => {
    setFormData(EMPTY_CREDENTIAL);
    setError('');
    setMessage('');
    setShowEditor(true);
  };

  const handleSaveCredential = async (
    event: FormEvent<HTMLFormElement>
  ) => {
    event.preventDefault();

    const vaultKey = vaultKeyRef.current;

    if (!vaultKey || !selectedCredentialId) {
      setError('Unlock your Vault before saving credentials.');
      return;
    }

    if (
      !formData.website.trim() ||
      !formData.username.trim() ||
      !formData.password
    ) {
      setError('Website, username, and password are required.');
      return;
    }

    setBusy(true);
    setError('');
    setMessage('');

    try {
      const id = createRecordId();

      const credentialToSave: CredentialData = {
        website: formData.website.trim(),
        username: formData.username.trim(),
        password: formData.password,
        notes: formData.notes,
      };

      const encryptedRecord = await encryptVaultRecord(
        vaultKey,
        credentialToSave,
        id
      );

      const result = await authorize(
        'vault_write',
        selectedCredentialId
      );

      await apiRequest('/api/vault/records', {
        method: 'POST',
        body: JSON.stringify({
          id,
          encryptedRecord,
          authorizationToken:
            result.authorization.authorizationToken,
          credentialId: result.authorization.credentialId,
        }),
      });

      setCredentials((previous) => [
        {
          id,
          ...credentialToSave,
          updatedAt: new Date().toISOString(),
        },
        ...previous,
      ]);

      setShowEditor(false);
      setFormData(EMPTY_CREDENTIAL);
      setMessage('Credential saved securely.');
    } catch (saveError) {
      setError(getFriendlyError(saveError));
    } finally {
      setBusy(false);
    }
  };

  const refreshEncryptedRecords = async (
    credentialId: string
  ): Promise<VaultRecord[]> => {
    const result = await authorize('vault_read', credentialId);
    return loadEncryptedRecords(result.authorization);
  };

  const handleRevealPassword = async (
    credential: DecryptedCredential
  ) => {
    if (visiblePasswordId === credential.id) {
      clearRevealedPasswords();
      return;
    }

    const vaultKey = vaultKeyRef.current;

    if (!vaultKey || !selectedCredentialId) {
      setError('Your Vault is locked.');
      return;
    }

    setBusy(true);
    setError('');
    setMessage('');

    try {
      const freshRecords = await refreshEncryptedRecords(
        selectedCredentialId
      );

      const matchingRecord = freshRecords.find(
        (record) => record.id === credential.id
      );

      if (!matchingRecord) {
        throw new Error(
          'This credential is no longer available in your Vault.'
        );
      }

      const decrypted = await decryptVaultRecord<CredentialData>(
        vaultKey,
        matchingRecord.encryptedRecord,
        matchingRecord.id
      );

      if (typeof decrypted.password !== 'string') {
        throw new Error('Unable to decrypt this password.');
      }

      clearRevealedPasswords();

      setRevealedPasswords({
        [credential.id]: decrypted.password,
      });

      setVisiblePasswordId(credential.id);

      revealTimerRef.current = setTimeout(() => {
        setRevealedPasswords({});
        setVisiblePasswordId(null);
        revealTimerRef.current = null;
      }, 30000);
    } catch (revealError) {
      setError(getFriendlyError(revealError));
    } finally {
      setBusy(false);
    }
  };

  const handleCopyPassword = async (
    credential: DecryptedCredential
  ) => {
    const vaultKey = vaultKeyRef.current;

    if (!vaultKey || !selectedCredentialId) {
      setError('Your Vault is locked.');
      return;
    }

    setBusy(true);
    setError('');
    setMessage('');

    try {
      const freshRecords = await refreshEncryptedRecords(
        selectedCredentialId
      );

      const matchingRecord = freshRecords.find(
        (record) => record.id === credential.id
      );

      if (!matchingRecord) {
        throw new Error('Credential not found in the Vault.');
      }

      const decrypted = await decryptVaultRecord<CredentialData>(
        vaultKey,
        matchingRecord.encryptedRecord,
        matchingRecord.id
      );

      if (
        typeof decrypted.password !== 'string' ||
        !decrypted.password
      ) {
        throw new Error('This credential has no password to copy.');
      }

      await navigator.clipboard.writeText(decrypted.password);
      setMessage('Password copied to clipboard.');
    } catch (copyError) {
      setError(getFriendlyError(copyError));
    } finally {
      setBusy(false);
    }
  };

  const handleLockVault = () => {
    lockVault();
    setMessage('Your Vault has been locked.');
    setError('');
  };

  if (status === 'loading') {
    return (
      <div className="vault-page">
        <div className="vault-loading">
          <div className="vault-spinner" />
          <span>Loading your secure Vault...</span>
        </div>
      </div>
    );
  }

  return (
    <div className="vault-page">
      <header className="vault-header">
        <div className="vault-header-icon">
          <LockKeyhole size={25} />
        </div>

        <span className="vault-eyebrow">UNWIND SECURITY</span>
        <h1>Unwind Vault</h1>

        <p>
          Your passwords, protected by your OFA passkey.
        </p>
      </header>

      <div className="vault-security-banner">
        <ShieldCheck size={20} />
        <div>
          <strong>Zero-knowledge encryption</strong>
          <span>
            Your credentials are encrypted in your browser.
            The server stores encrypted records, not readable passwords.
          </span>
        </div>
      </div>

      {error && (
        <div className="vault-feedback vault-error" role="alert">
          <AlertCircle size={18} />
          <span>{error}</span>
        </div>
      )}

      {message && (
        <div
          className="vault-feedback vault-success-message"
          role="status"
        >
          <CheckCircle2 size={18} />
          <span>{message}</span>
        </div>
      )}

      {status === 'legacy' && (
        <section className="vault-panel">
          <div className="vault-panel-icon">
            <AlertCircle size={26} />
          </div>

          <h2>Vault migration required</h2>

          <p className="vault-panel-description">
            This account contains a legacy Vault encryption envelope.
            The passkey-first Vault cannot safely unlock or replace it
            automatically. Your existing encrypted data has not been
            changed.
          </p>
        </section>
      )}

      {status === 'not-created' && (
        <section className="vault-panel">
          <div className="vault-panel-icon">
            <KeyRound size={27} />
          </div>

          <h2>Create your secure Vault</h2>

          <p className="vault-panel-description">
            Use an OFA passkey with PRF support to create your
            encryption key. No separate master password is required.
          </p>

          {passkeys.length === 0 && (
            <div className="vault-feedback vault-error">
              <AlertCircle size={18} />
              <span>
                Register an OFA passkey before creating your Vault.
              </span>
            </div>
          )}

          <button
            type="button"
            className="vault-primary-button"
            disabled={busy || passkeys.length === 0}
            onClick={() => void handleCreateVault()}
          >
            {busy ? (
              <>
                <span className="vault-button-spinner" />
                Creating secure Vault...
              </>
            ) : (
              <>
                <ShieldCheck size={18} />
                Create Vault with passkey
              </>
            )}
          </button>
        </section>
      )}

      {status === 'locked' && envelope && (
        <section className="vault-panel">
          <div className="vault-panel-icon">
            <LockKeyhole size={27} />
          </div>

          <h2>Your Vault is locked</h2>

          <p className="vault-panel-description">
            Choose a passkey linked to this Vault to unlock your
            encrypted credentials.
          </p>

          <div className="vault-form">
            <label htmlFor="vault-passkey">
              Linked OFA passkey
            </label>

            <select
              id="vault-passkey"
              value={selectedCredentialId}
              onChange={(event) =>
                setSelectedCredentialId(event.target.value)
              }
              disabled={busy}
            >
              <option value="">Choose a passkey</option>

              {envelope.wraps.map((wrap) => {
                const passkey = passkeys.find(
                  (item) =>
                    item.credentialId === wrap.credentialId
                );

                return (
                  <option
                    key={wrap.credentialId}
                    value={wrap.credentialId}
                  >
                    {passkey?.label ||
                      `Passkey ${wrap.credentialId.slice(0, 12)}...`}
                    {!passkey ? ' (not registered)' : ''}
                  </option>
                );
              })}
            </select>

            <button
              type="button"
              className="vault-primary-button"
              disabled={busy || !selectedCredentialId}
              onClick={() => void handleUnlockVault()}
            >
              {busy ? (
                <>
                  <span className="vault-button-spinner" />
                  Unlocking...
                </>
              ) : (
                <>
                  <UnlockKeyhole size={18} />
                  Unlock with passkey
                </>
              )}
            </button>
          </div>

          <p className="vault-coming-soon">
            Passkey authentication and local key derivation are
            required to access your credentials.
          </p>
        </section>
      )}

      {status === 'unlocked' && (
        <section className="vault-panel vault-unlocked-panel">
          <div className="vault-vault-toolbar">
            <div>
              <div className="vault-success-icon">
                <CheckCircle2 size={25} />
              </div>

              <span className="vault-unlocked-label">
                VAULT UNLOCKED
              </span>

              <h2>Your credentials</h2>

              <p className="vault-panel-description">
                {credentials.length} saved credential
                {credentials.length === 1 ? '' : 's'}
              </p>
            </div>

            <button
              type="button"
              className="vault-lock-button"
              onClick={handleLockVault}
              disabled={busy}
            >
              <LockKeyhole size={17} />
              Lock
            </button>
          </div>

          <button
            type="button"
            className="vault-primary-button vault-add-button"
            onClick={openNewCredential}
            disabled={busy}
          >
            <Plus size={18} />
            Add credential
          </button>

          {credentials.length === 0 && (
            <div className="vault-empty-state">
              <KeyRound size={30} />
              <h3>No credentials yet</h3>
              <p>
                Add your first login to start using your secure Vault.
              </p>
            </div>
          )}

          <div className="vault-credential-list">
            {credentials.map((credential) => (
              <article
                className="vault-credential-card"
                key={credential.id}
              >
                <div className="vault-credential-heading">
                  <div className="vault-credential-symbol">
                    <KeyRound size={19} />
                  </div>

                  <div className="vault-credential-title">
                    <strong>{credential.website}</strong>
                    <span>{credential.username}</span>
                  </div>
                </div>

                <div className="vault-credential-password">
                  <span>
                    {revealedPasswords[credential.id] ??
                      '••••••••••••'}
                  </span>

                  <button
                    type="button"
                    className="vault-icon-button"
                    title={
                      visiblePasswordId === credential.id
                        ? 'Hide password'
                        : 'Authorize and reveal password'
                    }
                    onClick={() =>
                      void handleRevealPassword(credential)
                    }
                    disabled={busy}
                  >
                    {visiblePasswordId === credential.id ? (
                      <EyeOff size={17} />
                    ) : (
                      <Eye size={17} />
                    )}
                  </button>

                  <button
                    type="button"
                    className="vault-icon-button"
                    title="Authorize and copy password"
                    onClick={() =>
                      void handleCopyPassword(credential)
                    }
                    disabled={busy}
                  >
                    <Copy size={17} />
                  </button>
                </div>

                {credential.notes && (
                  <p className="vault-credential-notes">
                    {credential.notes}
                  </p>
                )}
              </article>
            ))}
          </div>

          {showEditor && (
            <div className="vault-editor-overlay">
              <form
                className="vault-editor"
                onSubmit={(event) =>
                  void handleSaveCredential(event)
                }
              >
                <div className="vault-editor-heading">
                  <h3>Add credential</h3>

                  <button
                    type="button"
                    className="vault-icon-button"
                    onClick={() => setShowEditor(false)}
                    disabled={busy}
                    aria-label="Close editor"
                  >
                    ×
                  </button>
                </div>

                <label htmlFor="vault-website">Website</label>
                <input
                  id="vault-website"
                  type="text"
                  autoComplete="url"
                  placeholder="example.com"
                  value={formData.website}
                  onChange={(event) =>
                    setFormData((previous) => ({
                      ...previous,
                      website: event.target.value,
                    }))
                  }
                  required
                />

                <label htmlFor="vault-username">
                  Username or email
                </label>
                <input
                  id="vault-username"
                  type="text"
                  autoComplete="username"
                  placeholder="you@example.com"
                  value={formData.username}
                  onChange={(event) =>
                    setFormData((previous) => ({
                      ...previous,
                      username: event.target.value,
                    }))
                  }
                  required
                />

                <label htmlFor="vault-password">Password</label>
                <input
                  id="vault-password"
                  type="password"
                  autoComplete="new-password"
                  placeholder="Enter password"
                  value={formData.password}
                  onChange={(event) =>
                    setFormData((previous) => ({
                      ...previous,
                      password: event.target.value,
                    }))
                  }
                  required
                />

                <label htmlFor="vault-notes">
                  Notes (optional)
                </label>
                <textarea
                  id="vault-notes"
                  rows={3}
                  placeholder="Additional information"
                  value={formData.notes}
                  onChange={(event) =>
                    setFormData((previous) => ({
                      ...previous,
                      notes: event.target.value,
                    }))
                  }
                />

                <button
                  type="submit"
                  className="vault-primary-button"
                  disabled={busy}
                >
                  {busy ? (
                    <>
                      <span className="vault-button-spinner" />
                      Saving...
                    </>
                  ) : (
                    <>
                      <Save size={18} />
                      Save encrypted credential
                    </>
                  )}
                </button>

                <button
                  type="button"
                  className="vault-secondary-button"
                  onClick={() => setShowEditor(false)}
                  disabled={busy}
                >
                  Cancel
                </button>
              </form>
            </div>
          )}
        </section>
      )}

      <footer className="vault-footer">
        <ShieldCheck size={15} />
        <span>Protected by Unwind OFA</span>
      </footer>
    </div>
  );
}