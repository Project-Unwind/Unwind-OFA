'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import {
  Settings,
  ShieldCheck,
  Trash2,
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  ArrowUpRight,
  RefreshCw,
  LockKeyhole,
} from 'lucide-react';
import { startAuthentication } from '@simplewebauthn/browser';

import './settings.css';

interface AccountDeletionOptionsResponse {
  success: boolean;
  message?: string;
  challengeId?: string;
  options?: Parameters<typeof startAuthentication>[0]['optionsJSON'];
}

interface AccountDeletionPasskeyResponse {
  success: boolean;
  message?: string;
  authorizationToken?: string;
  expiresAt?: string;
}

interface AccountDeletionResponse {
  success: boolean;
  message?: string;
}

const CONFIRMATION_PHRASE = 'DELETE MY ACCOUNT';

export default function SettingsPage() {
  const router = useRouter();

  const [acknowledged, setAcknowledged] = useState(false);
  const [confirmation, setConfirmation] = useState('');
  const [deletionBusy, setDeletionBusy] = useState(false);
  const [deletionError, setDeletionError] = useState('');
  const [deletionMessage, setDeletionMessage] = useState('');

  const canDelete =
    acknowledged &&
    confirmation.trim() === CONFIRMATION_PHRASE &&
    !deletionBusy;

  const deleteAccount = async () => {
    if (!canDelete) return;

    setDeletionBusy(true);
    setDeletionError('');
    setDeletionMessage('');

    try {
      // Step 1: Request account-deletion passkey options.
      const optionsResponse = await fetch(
        '/api/auth/account-deletion/passkey/options',
        {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
          },
          cache: 'no-store',
        },
      );

      const optionsResult: AccountDeletionOptionsResponse =
        await optionsResponse.json();

      if (
        !optionsResponse.ok ||
        !optionsResult.success ||
        !optionsResult.options ||
        !optionsResult.challengeId
      ) {
        throw new Error(
          optionsResult.message ||
            'Unable to prepare account deletion verification.',
        );
      }

      // Step 2: Authenticate using the account's registered passkey.
      const authenticationResponse = await startAuthentication({
        optionsJSON: optionsResult.options,
      });

      // Step 3: Verify the passkey assertion.
      const verificationResponse = await fetch(
        '/api/auth/account-deletion/passkey/verify',
        {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
          },
          cache: 'no-store',
          body: JSON.stringify({
            challengeId: optionsResult.challengeId,
            response: authenticationResponse,
          }),
        },
      );

      const verificationResult: AccountDeletionPasskeyResponse =
        await verificationResponse.json();

      if (
        !verificationResponse.ok ||
        !verificationResult.success ||
        !verificationResult.authorizationToken
      ) {
        throw new Error(
          verificationResult.message ||
            'Passkey verification failed.',
        );
      }

      // Keep the short-lived authorization token in memory only.
      const authorizationToken =
        verificationResult.authorizationToken;

      // Step 4: Submit the final account deletion request.
      const deletionResponse = await fetch('/api/auth/account', {
        method: 'DELETE',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
        },
        cache: 'no-store',
        body: JSON.stringify({
          authorizationToken,
          confirmation: CONFIRMATION_PHRASE,
        }),
      });

      const deletionResult: AccountDeletionResponse =
        await deletionResponse.json();

      if (!deletionResponse.ok || !deletionResult.success) {
        throw new Error(
          deletionResult.message ||
            'Unable to delete your account.',
        );
      }

      setDeletionMessage(
        'Your Unwind OFA account has been permanently deleted. Redirecting to Login...',
      );

      // The backend clears the session cookie after successful deletion.
      router.replace('/login');
      router.refresh();
    } catch (error: unknown) {
      if (
        error instanceof Error &&
        error.name === 'NotAllowedError'
      ) {
        setDeletionError(
          'Passkey verification was cancelled or not completed. Your account has not been deleted.',
        );
      } else {
        setDeletionError(
          error instanceof Error
            ? error.message
            : 'An unexpected error occurred during account deletion.',
        );
      }
    } finally {
      setDeletionBusy(false);
    }
  };

  return (
    <main className="settings-page">
      <header className="settings-header">
        <div>
          <span className="settings-eyebrow">
            UNWIND OFA / ACCOUNT SETTINGS
          </span>

          <h1>Account settings.</h1>

          <p>
            Manage your account and review the controls that
            protect your Unwind OFA identity.
          </p>
        </div>

        <div className="settings-header-icon">
          <Settings size={25} />
        </div>
      </header>

      <section className="settings-overview">
        <div className="settings-overview-icon">
          <ShieldCheck size={25} />
        </div>

        <div>
          <span>ACCOUNT CONTROL</span>
          <h2>Your identity. Your control.</h2>
          <p>
            Manage your security settings and account lifecycle
            through authenticated account controls.
          </p>
        </div>
      </section>

      <section className="settings-section">
        <div className="settings-section-heading">
          <span>ACCOUNT MANAGEMENT</span>
          <h2>Manage your account</h2>
          <p>
            Access your account information and security
            management tools.
          </p>
        </div>

        <div className="settings-links">
          <Link
            href="/dashboard/profile"
            className="settings-link-card"
          >
            <div className="settings-link-icon">
              <Settings size={20} />
            </div>

            <div>
              <h3>Account profile</h3>
              <p>
                Review your identity information and registered
                email address.
              </p>
            </div>

            <ArrowUpRight size={17} />
          </Link>

          <Link
            href="/dashboard/security"
            className="settings-link-card"
          >
            <div className="settings-link-icon">
              <ShieldCheck size={20} />
            </div>

            <div>
              <h3>Security Center</h3>
              <p>
                Review your account protection and security status.
              </p>
            </div>

            <ArrowUpRight size={17} />
          </Link>

          <Link
            href="/dashboard/passkeys"
            className="settings-link-card"
          >
            <div className="settings-link-icon">
              <KeyRound size={20} />
            </div>

            <div>
              <h3>Passkey management</h3>
              <p>
                Manage the passkeys protecting your identity.
              </p>
            </div>

            <ArrowUpRight size={17} />
          </Link>
        </div>
      </section>

      <section className="settings-section settings-danger-section">
        <div className="settings-section-heading">
          <span>PERMANENT ACCOUNT ACTION</span>
          <h2>Delete your account</h2>
          <p>
            Permanently remove your Unwind OFA account and its
            associated authentication records.
          </p>
        </div>

        <div className="settings-danger-panel">
          <div className="settings-danger-heading">
            <div className="settings-danger-icon">
              <Trash2 size={22} />
            </div>

            <div>
              <span>IRREVERSIBLE ACTION</span>
              <h3>Permanently delete account</h3>
            </div>
          </div>

          <div className="settings-danger-warning">
            <AlertTriangle size={19} />

            <div>
              <strong>This action cannot be undone.</strong>
              <p>
                Once deletion succeeds, your account and associated
                passkeys, active sessions, recovery records, and
                account-related authentication records will be
                permanently removed.
              </p>
            </div>
          </div>

          <div className="settings-deletion-requirements">
            <h4>Before proceeding, understand that:</h4>

            <ul>
              <li>
                Your Unwind OFA account will no longer be accessible.
              </li>
              <li>
                Your registered passkeys and recovery codes will
                be deleted.
              </li>
              <li>
                Your active sessions and account authorizations
                will be revoked through account deletion.
              </li>
              <li>
                This operation cannot be reversed through the
                account recovery process.
              </li>
            </ul>
          </div>

          <div className="settings-deletion-divider" />

          <div className="settings-deletion-confirmation">
            <span className="settings-confirmation-step">
              CONFIRMATION
            </span>

            <h4>Confirm that you understand the consequences.</h4>

            <label className="settings-acknowledgment">
              <input
                type="checkbox"
                checked={acknowledged}
                onChange={(event) => {
                  setAcknowledged(event.target.checked);
                  setDeletionError('');
                }}
                disabled={deletionBusy}
              />

              <span>
                I understand that deleting my account is permanent
                and that my associated account records will be
                removed.
              </span>
            </label>

            <label
              className="settings-phrase-label"
              htmlFor="account-deletion-confirmation"
            >
              Type <strong>DELETE MY ACCOUNT</strong> to continue.
            </label>

            <input
              id="account-deletion-confirmation"
              className="settings-phrase-input"
              type="text"
              value={confirmation}
              onChange={(event) => {
                setConfirmation(event.target.value);
                setDeletionError('');
              }}
              placeholder="DELETE MY ACCOUNT"
              autoComplete="off"
              spellCheck={false}
              maxLength={50}
              disabled={deletionBusy}
            />

            <p className="settings-confirmation-hint">
              The confirmation phrase must match exactly.
            </p>
          </div>

          {deletionError && (
            <div
              className="settings-deletion-error"
              role="alert"
            >
              <AlertTriangle size={17} />
              <span>{deletionError}</span>
            </div>
          )}

          {deletionMessage && (
            <div
              className="settings-deletion-success"
              role="status"
            >
              <CheckCircle2 size={17} />
              <span>{deletionMessage}</span>
            </div>
          )}

          <div className="settings-deletion-footer">
            <div className="settings-passkey-note">
              <LockKeyhole size={17} />
              <span>
                Passkey verification is required before deletion.
              </span>
            </div>

            <button
              type="button"
              className="settings-delete-button"
              onClick={() => void deleteAccount()}
              disabled={!canDelete}
            >
              {deletionBusy ? (
                <>
                  <RefreshCw
                    size={16}
                    className="settings-spin"
                  />
                  Processing...
                </>
              ) : (
                <>
                  <Trash2 size={16} />
                  Permanently delete account
                </>
              )}
            </button>
          </div>
        </div>
      </section>

      <section className="settings-privacy-note">
        <ShieldCheck size={22} />

        <div>
          <span>PRIVACY MINDED BY DESIGN</span>
          <h3>Security remains part of every account action.</h3>
          <p>
            Account deletion requires an authenticated session
            and fresh passkey verification. The temporary
            authorization token is kept in memory and is not
            saved in browser storage.
          </p>
        </div>
      </section>
    </main>
  );
}