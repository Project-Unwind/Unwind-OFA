'use client';

import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
} from 'react';

import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  LockKeyhole,
  LockKeyholeOpen,
  ShieldCheck,
  UnlockKeyhole,
} from 'lucide-react';

import {
  createVault,
  unlockVault,
  type VaultKeyEnvelope,
} from '../lib/vault/crypto';

import './VaultPage.css';

interface ApiResponse {
  success: boolean;
  message?: string;
}

interface VaultResponse extends ApiResponse {
  vault?: {
    keyEnvelope: VaultKeyEnvelope;
    createdAt: string;
    updatedAt: string;
  };
}

type VaultStatus = 'loading' | 'not-created' | 'locked' | 'unlocked';

async function readApiResponse<T extends ApiResponse>(
  response: Response
): Promise<T> {
  let result: T;

  try {
    result = await response.json() as T;
  } catch {
    throw new Error('The server returned an invalid response.');
  }

  if (!response.ok || !result.success) {
    throw new Error(
      result.message || 'Something went wrong. Please try again.'
    );
  }

  return result;
}

export default function VaultPage() {
  const [status, setStatus] = useState<VaultStatus>('loading');

  const [keyEnvelope, setKeyEnvelope] =
    useState<VaultKeyEnvelope | null>(null);

  const [masterPassword, setMasterPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] =
    useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');

  const vaultKeyRef = useRef<CryptoKey | null>(null);
  const passwordInputRef = useRef<HTMLInputElement>(null);

  const clearMessages = () => {
    setError('');
    setMessage('');
  };

  const loadVault = useCallback(async () => {
    setStatus('loading');
    clearMessages();

    try {
      const response = await fetch('/api/vault', {
        method: 'GET',
        credentials: 'include',
        cache: 'no-store',
      });

      if (response.status === 404) {
        setKeyEnvelope(null);
        setStatus('not-created');
        return;
      }

      const result =
        await readApiResponse<VaultResponse>(response);

      if (!result.vault?.keyEnvelope) {
        throw new Error('The vault response is incomplete.');
      }

      setKeyEnvelope(result.vault.keyEnvelope);
      setStatus('locked');
    } catch (err: unknown) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to load your vault.'
      );

      setStatus('locked');
    }
  }, []);

  useEffect(() => {
    void loadVault();

    return () => {
      vaultKeyRef.current = null;
    };
  }, [loadVault]);

  async function handleCreateVault(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();
    clearMessages();

    if (masterPassword.length < 12) {
      setError(
        'Your master password must contain at least 12 characters.'
      );
      return;
    }

    if (masterPassword !== confirmPassword) {
      setError('Your master passwords do not match.');
      return;
    }

    setBusy(true);

    let createdVault: Awaited<ReturnType<typeof createVault>> | null =
      null;

    try {
      createdVault = await createVault(masterPassword);

      const response = await fetch('/api/vault', {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          keyEnvelope: createdVault.keyEnvelope,
        }),
      });

      await readApiResponse<VaultResponse>(response);

      vaultKeyRef.current = createdVault.vaultKey;

      setKeyEnvelope(createdVault.keyEnvelope);
      setMasterPassword('');
      setConfirmPassword('');
      setStatus('unlocked');

      setMessage('Your Unwind Vault has been created successfully.');
    } catch (err: unknown) {
      vaultKeyRef.current = null;

      setError(
        err instanceof Error
          ? err.message
          : 'Unable to create your vault.'
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlockVault(
    event: FormEvent<HTMLFormElement>
  ) {
    event.preventDefault();
    clearMessages();

    if (!keyEnvelope) {
      setError('Vault encryption information is unavailable.');
      return;
    }

    if (!masterPassword) {
      setError('Enter your master password.');
      return;
    }

    setBusy(true);

    try {
      const vaultKey = await unlockVault(
        masterPassword,
        keyEnvelope
      );

      vaultKeyRef.current = vaultKey;

      setMasterPassword('');
      setStatus('unlocked');

      setMessage('Your vault is now unlocked.');
    } catch (err: unknown) {
      vaultKeyRef.current = null;

      setError(
        err instanceof Error
          ? err.message
          : 'Unable to unlock your vault.'
      );
    } finally {
      setBusy(false);
    }
  }

  function handleLockVault() {
    vaultKeyRef.current = null;

    setMasterPassword('');
    setConfirmPassword('');

    clearMessages();
    setStatus('locked');
  }

  function handlePasswordChange(value: string) {
    setMasterPassword(value);
    setError('');
  }

  return (
    <section className="vault-page">
      <header className="vault-header">
        <div>
          <span className="vault-eyebrow">
            UNWIND ECOSYSTEM / VAULT
          </span>

          <h1>Unwind Vault<span>.</span></h1>

          <p>
            Your private space for passwords and digital credentials.
          </p>
        </div>

        <div className="vault-header-icon">
          <LockKeyhole size={25} />
        </div>
      </header>

      <div className="vault-security-banner">
        <div className="vault-banner-icon">
          <ShieldCheck size={22} />
        </div>

        <div>
          <strong>Privacy minded by design</strong>
          <p>
            Your master password stays on your device.
            Vault encryption and decryption happen in your browser.
          </p>
        </div>
      </div>

      {status === 'loading' && (
        <div className="vault-panel vault-loading">
          <div className="vault-spinner" />
          <p>Checking your secure vault...</p>
        </div>
      )}

      {status === 'not-created' && (
        <div className="vault-panel">
          <div className="vault-panel-icon">
            <LockKeyhole size={28} />
          </div>

          <h2>Create your secure vault</h2>

          <p className="vault-panel-description">
            Set a separate master password to protect your
            passwords and credentials.
          </p>

          <div className="vault-important-notice">
            <AlertCircle size={19} />

            <p>
              Your master password cannot be recovered by Unwind.
              If you forget it, your encrypted vault data cannot
              be decrypted using your OFA account password.
            </p>
          </div>

          <form
            className="vault-form"
            onSubmit={handleCreateVault}
          >
            <label htmlFor="vault-master-password">
              Master password
            </label>

            <div className="vault-password-field">
              <KeyRound size={18} />

              <input
                ref={passwordInputRef}
                id="vault-master-password"
                type={showPassword ? 'text' : 'password'}
                value={masterPassword}
                onChange={(event) =>
                  handlePasswordChange(event.target.value)
                }
                placeholder="Create a strong master password"
                autoComplete="new-password"
                minLength={12}
                required
                disabled={busy}
              />

              <button
                type="button"
                className="vault-visibility-button"
                onClick={() => setShowPassword(!showPassword)}
                aria-label={
                  showPassword ? 'Hide password' : 'Show password'
                }
              >
                {showPassword ? <EyeOff size={19} /> : <Eye size={19} />}
              </button>
            </div>

            <label htmlFor="vault-confirm-password">
              Confirm master password
            </label>

            <div className="vault-password-field">
              <KeyRound size={18} />

              <input
                id="vault-confirm-password"
                type={showConfirmPassword ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(event) =>
                  setConfirmPassword(event.target.value)
                }
                placeholder="Enter your master password again"
                autoComplete="new-password"
                minLength={12}
                required
                disabled={busy}
              />

              <button
                type="button"
                className="vault-visibility-button"
                onClick={() =>
                  setShowConfirmPassword(!showConfirmPassword)
                }
                aria-label={
                  showConfirmPassword
                    ? 'Hide password'
                    : 'Show password'
                }
              >
                {showConfirmPassword
                  ? <EyeOff size={19} />
                  : <Eye size={19} />}
              </button>
            </div>

            {error && (
              <div className="vault-feedback vault-error">
                <AlertCircle size={18} />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              className="vault-primary-button"
              disabled={busy}
            >
              {busy ? (
                <>
                  <span className="vault-button-spinner" />
                  Creating your vault...
                </>
              ) : (
                <>
                  <LockKeyhole size={18} />
                  Create secure vault
                </>
              )}
            </button>
          </form>
        </div>
      )}

      {status === 'locked' && (
        <div className="vault-panel">
          <div className="vault-panel-icon">
            <LockKeyhole size={28} />
          </div>

          <h2>Your vault is locked</h2>

          <p className="vault-panel-description">
            Enter your master password to access your encrypted vault.
          </p>

          <form
            className="vault-form"
            onSubmit={handleUnlockVault}
          >
            <label htmlFor="vault-unlock-password">
              Master password
            </label>

            <div className="vault-password-field">
              <KeyRound size={18} />

              <input
                ref={passwordInputRef}
                id="vault-unlock-password"
                type={showPassword ? 'text' : 'password'}
                value={masterPassword}
                onChange={(event) =>
                  handlePasswordChange(event.target.value)
                }
                placeholder="Enter your master password"
                autoComplete="current-password"
                required
                disabled={busy}
              />

              <button
                type="button"
                className="vault-visibility-button"
                onClick={() => setShowPassword(!showPassword)}
                aria-label={
                  showPassword ? 'Hide password' : 'Show password'
                }
              >
                {showPassword ? <EyeOff size={19} /> : <Eye size={19} />}
              </button>
            </div>

            {error && (
              <div className="vault-feedback vault-error">
                <AlertCircle size={18} />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              className="vault-primary-button"
              disabled={busy}
            >
              {busy ? (
                <>
                  <span className="vault-button-spinner" />
                  Unlocking...
                </>
              ) : (
                <>
                  <UnlockKeyhole size={18} />
                  Unlock vault
                </>
              )}
            </button>
          </form>

          <button
            type="button"
            className="vault-secondary-button"
            onClick={() => {
              setMasterPassword('');
              setError('');
              void loadVault();
            }}
          >
            Refresh vault status
          </button>
        </div>
      )}

      {status === 'unlocked' && (
        <div className="vault-panel vault-unlocked-panel">
          <div className="vault-success-icon">
            <CheckCircle2 size={30} />
          </div>

          <span className="vault-unlocked-label">
            VAULT UNLOCKED
          </span>

          <h2>Your secure space is ready.</h2>

          <p className="vault-panel-description">
            Your encryption key is active in this browser session.
          </p>

          <div className="vault-unlocked-details">
            <div>
              <ShieldCheck size={20} />
              <span>End-to-end encrypted storage</span>
            </div>

            <div>
              <LockKeyholeOpen size={20} />
              <span>Local encryption and decryption</span>
            </div>

            <div>
              <KeyRound size={20} />
              <span>Master password protected</span>
            </div>
          </div>

          <button
            type="button"
            className="vault-lock-button"
            onClick={handleLockVault}
          >
            <LockKeyhole size={18} />
            Lock vault
          </button>

          <p className="vault-coming-soon">
            Your credential manager is the next step.
          </p>
        </div>
      )}

      {message && (
        <div className="vault-feedback vault-success-message">
          <CheckCircle2 size={18} />
          <span>{message}</span>
        </div>
      )}

      <footer className="vault-footer">
        <ShieldCheck size={16} />
        <span>
          One identity. One secure ecosystem.
        </span>
      </footer>
    </section>
  );
}