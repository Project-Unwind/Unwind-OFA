'use client';

import { useCallback, useEffect, useState } from 'react';
import { startRegistration } from '@simplewebauthn/browser';
import { useAuth } from '../context/AuthContext';
import {
  ShieldCheck,
  LockKeyhole,
  Fingerprint,
  LogOut,
  Plus,
  RefreshCw,
} from 'lucide-react';
import './DashboardPage.css';

interface Passkey {
  credentialId: string;
  deviceType: string | null;
  backedUp: boolean;
  transports: string[];
  aaguid: string | null;
  createdAt: string;
  lastUsedAt: string | null;
}

interface ApiResponse {
  success: boolean;
  message?: string;
  passkeys?: Passkey[];
  challengeId?: string;
  options?: any;
}

function getErrorMessage(error: unknown): string {
  return error instanceof Error
    ? error.message
    : 'Something went wrong. Please try again.';
}

function DashboardPage() {
  const { user, signOut } = useAuth();

  const [passkeys, setPasskeys] = useState<Passkey[]>([]);
  const [isLoadingPasskeys, setIsLoadingPasskeys] = useState(true);
  const [isAddingPasskey, setIsAddingPasskey] = useState(false);
  const [passkeyError, setPasskeyError] = useState('');
  const [passkeyMessage, setPasskeyMessage] = useState('');

  const loadPasskeys = useCallback(async (): Promise<void> => {
    setIsLoadingPasskeys(true);
    setPasskeyError('');

    try {
      const response = await fetch('/api/auth/passkeys', {
        method: 'GET',
        credentials: 'include',
      });

      const data: ApiResponse = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || 'Unable to load your passkeys.');
      }

      setPasskeys(data.passkeys || []);
    } catch (error: unknown) {
      setPasskeyError(getErrorMessage(error));
    } finally {
      setIsLoadingPasskeys(false);
    }
  }, []);

  useEffect(() => {
    void loadPasskeys();
  }, [loadPasskeys]);

async function handleAddPasskey(): Promise<void> {
  setIsAddingPasskey(true);
  setPasskeyError('');
  setPasskeyMessage('');

  try {
    const optionsResponse = await fetch(
      '/api/auth/passkeys/add/options',
      {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
        },
      }
    );

    const optionsData: ApiResponse = await optionsResponse.json();

    if (
      !optionsResponse.ok ||
      !optionsData.success ||
      !optionsData.challengeId ||
      !optionsData.options
    ) {
      throw new Error(
        optionsData.message || 'Unable to start passkey registration.'
      );
    }

    let registrationResponse;

    try {
      registrationResponse = await startRegistration({
        optionsJSON: optionsData.options,
      });
    } catch (error: unknown) {
      const errorName =
        error instanceof Error ? error.name : '';

      if (errorName === 'InvalidStateError') {
        throw new Error(
          'This authenticator already has a passkey registered for Unwind OFA. ' +
          'Choose a different authenticator or create a genuinely new passkey.'
        );
      }

      if (errorName === 'NotAllowedError') {
        throw new Error(
          'Passkey registration was cancelled or timed out. Please try again.'
        );
      }

      throw error;
    }

    const verifyResponse = await fetch(
      '/api/auth/passkeys/add/verify',
      {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          challengeId: optionsData.challengeId,
          response: registrationResponse,
        }),
      }
    );

    const verifyData: ApiResponse = await verifyResponse.json();

    if (!verifyResponse.ok || !verifyData.success) {
      throw new Error(
        verifyData.message || 'Unable to register your new passkey.'
      );
    }

    setPasskeyMessage(
      verifyData.message || 'Your new passkey was added successfully.'
    );

    await loadPasskeys();
  } catch (error: unknown) {
    setPasskeyError(getErrorMessage(error));
  } finally {
    setIsAddingPasskey(false);
  }
}

  async function handleSignOut(): Promise<void> {
    try {
      await signOut();
    } catch (error: unknown) {
      console.error(
        'Sign out failed:',
        error instanceof Error ? error.message : error
      );
    }
  }

  return (
    <div className="dashboard-page">
      <header className="dashboard-header">
        <div>
          <span className="dashboard-eyebrow">UNWIND OFA</span>
          <h1>Your security hub.</h1>
          <p>One identity. One secure ecosystem.</p>
        </div>

        <button
          className="dashboard-signout"
          onClick={handleSignOut}
        >
          <LogOut size={17} />
          Sign out
        </button>
      </header>

      <section className="dashboard-welcome">
        <div className="dashboard-welcome-icon">
          <ShieldCheck size={28} />
        </div>

        <div>
          <span>YOUR ACCOUNT</span>
          <h2>Welcome to Unwind OFA</h2>
          <p>{user?.email || 'Authenticated user'}</p>
        </div>
      </section>

      <section className="dashboard-section">
        <div className="dashboard-section-heading">
          <span>YOUR SECURITY</span>
          <h2>Everything in one place.</h2>
        </div>

        <div className="dashboard-grid">
          <article className="dashboard-card">
            <div className="dashboard-card-icon">
              <Fingerprint size={23} />
            </div>
            <h3>Unwind Identity</h3>
            <p>
              Your central identity for accessing the Unwind ecosystem.
            </p>
            <span className="dashboard-status">
              Identity foundation
            </span>
          </article>

          <article className="dashboard-card">
            <div className="dashboard-card-icon">
              <LockKeyhole size={23} />
            </div>
            <h3>Unwind Vault</h3>
            <p>
              Your future zero-knowledge encrypted password vault.
            </p>
            <span className="dashboard-status">Coming soon</span>
          </article>

          <article className="dashboard-card">
            <div className="dashboard-card-icon">
              <ShieldCheck size={23} />
            </div>
            <h3>Unwind Connect</h3>
            <p>
              A unified sign-in experience across Unwind products.
            </p>
            <span className="dashboard-status">Coming soon</span>
          </article>
        </div>
      </section>

      <section className="dashboard-section dashboard-passkeys">
        <div className="dashboard-section-heading">
          <span>PASSKEY MANAGEMENT</span>
          <h2>Your trusted devices.</h2>
          <p className="dashboard-passkey-description">
            Manage the passkeys connected to your Unwind OFA identity.
          </p>
        </div>

        <div className="dashboard-passkey-panel">
          <div className="dashboard-passkey-panel-header">
            <div>
              <h3>Registered passkeys</h3>
              <p>
                {passkeys.length}{' '}
                {passkeys.length === 1 ? 'passkey' : 'passkeys'} connected
              </p>
            </div>

            <button
              className="dashboard-add-passkey"
              onClick={handleAddPasskey}
              disabled={isAddingPasskey || isLoadingPasskeys}
            >
              {isAddingPasskey ? (
                <RefreshCw size={17} className="dashboard-spin" />
              ) : (
                <Plus size={17} />
              )}
              {isAddingPasskey ? 'Adding passkey...' : 'Add Passkey'}
            </button>
          </div>

          {passkeyError && (
            <div className="dashboard-passkey-alert error">
              {passkeyError}
            </div>
          )}

          {passkeyMessage && (
            <div className="dashboard-passkey-alert success">
              {passkeyMessage}
            </div>
          )}

          {isLoadingPasskeys ? (
            <div className="dashboard-passkey-empty">
              <RefreshCw size={20} className="dashboard-spin" />
              <p>Loading your registered passkeys...</p>
            </div>
          ) : passkeys.length === 0 ? (
            <div className="dashboard-passkey-empty">
              <Fingerprint size={30} />
              <h4>No passkeys found</h4>
              <p>Add a passkey to strengthen your account security.</p>
            </div>
          ) : (
            <div className="dashboard-passkey-list">
              {passkeys.map((passkey) => (
                <article
                  className="dashboard-passkey-item"
                  key={passkey.credentialId}
                >
                  <div className="dashboard-passkey-icon">
                    <Fingerprint size={22} />
                  </div>

                  <div className="dashboard-passkey-details">
                    <h4>
                      {passkey.deviceType === 'multiDevice'
                        ? 'Synced passkey'
                        : 'Device passkey'}
                    </h4>

                    <p>
                      Added{' '}
                      {new Date(passkey.createdAt).toLocaleDateString()}
                    </p>

                    <span>
                      {passkey.backedUp
                        ? 'Backup enabled'
                        : 'Device-bound'}
                      {passkey.lastUsedAt
                        ? ` · Last used ${new Date(
                            passkey.lastUsedAt
                          ).toLocaleDateString()}`
                        : ''}
                    </span>
                  </div>

                  <span className="dashboard-passkey-active">
                    <span />
                    Active
                  </span>
                </article>
              ))}
            </div>
          )}

          <button
            className="dashboard-refresh-passkeys"
            onClick={() => void loadPasskeys()}
            disabled={isLoadingPasskeys || isAddingPasskey}
          >
            <RefreshCw size={14} />
            Refresh passkeys
          </button>
        </div>
      </section>
    </div>
  );
}

export default DashboardPage;