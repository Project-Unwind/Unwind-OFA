'use client';

import { useCallback, useEffect, useState } from 'react';
import { startRegistration } from '@simplewebauthn/browser';
import {
  Fingerprint,
  Plus,
  RefreshCw,
  Pencil,
  Trash2,
  Check,
  X,
  ShieldCheck,
  Smartphone,
  Monitor,
  KeyRound,
} from 'lucide-react';

import './DashboardPage.css';
import './PasskeysPage.css';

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

interface ApiResponse {
  success: boolean;
  message?: string;
  passkeys?: Passkey[];
  challengeId?: string;
  options?: any;
}

function getErrorMessage(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }

  return 'Something went wrong. Please try again.';
}

function formatDate(value: string | null): string {
  if (!value) {
    return 'Never';
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return 'Unknown';
  }

  return date.toLocaleString(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
}

function PasskeysPage() {
  const [passkeys, setPasskeys] = useState<Passkey[]>([]);
  const [loading, setLoading] = useState(true);
  const [adding, setAdding] = useState(false);
  const [busyCredential, setBusyCredential] = useState<string | null>(null);
  const [editingCredential, setEditingCredential] = useState<string | null>(null);
  const [editingLabel, setEditingLabel] = useState('');
  const [message, setMessage] = useState('');
  const [messageType, setMessageType] = useState<'success' | 'error'>('success');

  const showMessage = (
    text: string,
    type: 'success' | 'error',
  ) => {
    setMessage(text);
    setMessageType(type);
  };

  const loadPasskeys = useCallback(async () => {
    setLoading(true);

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
      showMessage(getErrorMessage(error), 'error');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadPasskeys();
  }, [loadPasskeys]);

  const handleAddPasskey = async () => {
    setAdding(true);
    setMessage('');

    try {
      const optionsResponse = await fetch(
        '/api/auth/passkeys/add/options',
        {
          method: 'POST',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
          },
        },
      );

      const optionsData: ApiResponse = await optionsResponse.json();

      if (
        !optionsResponse.ok ||
        !optionsData.success ||
        !optionsData.options ||
        !optionsData.challengeId
      ) {
        throw new Error(
          optionsData.message || 'Unable to start passkey registration.',
        );
      }

    const registrationResponse = await startRegistration({
        optionsJSON: optionsData.options,
      });

      // Keep PRF extension results inside the browser.
      // They must never be transmitted to the API.
      const {
        prf: _prfResults,
        ...safeExtensionResults
      } = registrationResponse.clientExtensionResults || {};

      const safeRegistrationResponse = {
        ...registrationResponse,
        clientExtensionResults: safeExtensionResults,
      };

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
            response: safeRegistrationResponse,
          }),
        },
      );

      const verifyData: ApiResponse = await verifyResponse.json();

      if (!verifyResponse.ok || !verifyData.success) {
        throw new Error(
          verifyData.message || 'Passkey registration could not be completed.',
        );
      }

      showMessage('Your new passkey has been added successfully.', 'success');
      await loadPasskeys();
    } catch (error: unknown) {
      if (error instanceof Error && error.name === 'InvalidStateError') {
        showMessage(
          'This authenticator already has a passkey registered for this account.',
          'error',
        );
      } else if (error instanceof Error && error.name === 'NotAllowedError') {
        showMessage('Passkey registration was cancelled or timed out.', 'error');
      } else {
        showMessage(getErrorMessage(error), 'error');
      }
    } finally {
      setAdding(false);
    }
  };

  const startEditing = (passkey: Passkey) => {
    setEditingCredential(passkey.credentialId);
    setEditingLabel(passkey.label || '');
    setMessage('');
  };

  const cancelEditing = () => {
    setEditingCredential(null);
    setEditingLabel('');
  };

  const handleRename = async (credentialId: string) => {
    const label = editingLabel.trim();

    if (!label) {
      showMessage('Please enter a name for this passkey.', 'error');
      return;
    }

    if (label.length > 50) {
      showMessage('Passkey names must be 50 characters or fewer.', 'error');
      return;
    }

    setBusyCredential(credentialId);
    setMessage('');

    try {
      const response = await fetch(
        `/api/auth/passkeys/${encodeURIComponent(credentialId)}`,
        {
          method: 'PATCH',
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({ label }),
        },
      );

      const data: ApiResponse = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || 'Unable to rename this passkey.');
      }

      setPasskeys((current) =>
        current.map((passkey) =>
          passkey.credentialId === credentialId
            ? { ...passkey, label }
            : passkey,
        ),
      );

      cancelEditing();
      showMessage('Passkey name updated.', 'success');
    } catch (error: unknown) {
      showMessage(getErrorMessage(error), 'error');
    } finally {
      setBusyCredential(null);
    }
  };

  const handleRevoke = async (passkey: Passkey) => {
    if (passkeys.length <= 1) {
      showMessage(
        'You must keep at least one passkey registered to your account.',
        'error',
      );
      return;
    }

    const confirmed = window.confirm(
      `Revoke "${passkey.label || 'this passkey'}"? It will no longer be accepted by Unwind OFA. This does not delete it from your device or password manager.`,
    );

    if (!confirmed) {
      return;
    }

    setBusyCredential(passkey.credentialId);
    setMessage('');

    try {
      const response = await fetch(
        `/api/auth/passkeys/${encodeURIComponent(passkey.credentialId)}`,
        {
          method: 'DELETE',
          credentials: 'include',
        },
      );

      const data: ApiResponse = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || 'Unable to revoke this passkey.');
      }

      setPasskeys((current) =>
        current.filter(
          (item) => item.credentialId !== passkey.credentialId,
        ),
      );

      showMessage('Passkey revoked successfully.', 'success');
    } catch (error: unknown) {
      showMessage(getErrorMessage(error), 'error');
    } finally {
      setBusyCredential(null);
    }
  };

  return (
    <div className="dashboard-page passkeys-page">
      <header className="dashboard-header">
        <div>
          <span className="dashboard-eyebrow">
            UNWIND OFA / SECURITY
          </span>
          <h1>Passkey manager.</h1>
          <p>Manage the devices you use to access your identity.</p>
        </div>
      </header>

      <section className="dashboard-section passkeys-section">
        <div className="dashboard-section-heading">
          <span>YOUR AUTHENTICATORS</span>
          <h2>Your registered passkeys.</h2>
        </div>

        <p className="dashboard-passkey-description">
          Passkeys let you sign in securely using your device's built-in
          authentication, such as biometrics, a PIN or a security key.
        </p>

        <div className="dashboard-passkey-panel">
          <div className="dashboard-passkey-panel-header">
            <div>
              <h3>Registered devices</h3>
              <p>
                {passkeys.length}{' '}
                {passkeys.length === 1 ? 'passkey' : 'passkeys'} registered
              </p>
            </div>

            <button
              type="button"
              className="dashboard-add-passkey"
              onClick={handleAddPasskey}
              disabled={adding || loading}
            >
              <Plus size={17} />
              {adding ? 'Adding passkey...' : 'Add passkey'}
            </button>
          </div>

          {loading ? (
            <div className="passkeys-loading">
              <RefreshCw size={22} className="dashboard-spin" />
              <p>Loading your registered passkeys...</p>
            </div>
          ) : passkeys.length === 0 ? (
            <div className="dashboard-passkey-empty">
              <Fingerprint size={35} />
              <h4>No passkeys found</h4>
              <p>
                Add a passkey to make this device an authenticator for
                your Unwind OFA account.
              </p>
            </div>
          ) : (
            <div className="dashboard-passkey-list">
              {passkeys.map((passkey) => {
                const isEditing =
                  editingCredential === passkey.credentialId;
                const isBusy =
                  busyCredential === passkey.credentialId;

                return (
                  <article
                    className="dashboard-passkey-item"
                    key={passkey.credentialId}
                  >
                    <div className="dashboard-passkey-icon">
                      {passkey.deviceType === 'multiDevice' ? (
                        <Smartphone size={21} />
                      ) : (
                        <Monitor size={21} />
                      )}
                    </div>

                    <div className="dashboard-passkey-details">
                      {isEditing ? (
                        <div className="passkey-edit-row">
                          <input
                            type="text"
                            value={editingLabel}
                            maxLength={50}
                            autoFocus
                            aria-label="Passkey name"
                            onChange={(event) =>
                              setEditingLabel(event.target.value)
                            }
                            onKeyDown={(event) => {
                              if (event.key === 'Enter') {
                                void handleRename(passkey.credentialId);
                              }

                              if (event.key === 'Escape') {
                                cancelEditing();
                              }
                            }}
                          />

                          <button
                            type="button"
                            aria-label="Save passkey name"
                            title="Save name"
                            disabled={isBusy}
                            onClick={() =>
                              void handleRename(passkey.credentialId)
                            }
                          >
                            <Check size={17} />
                          </button>

                          <button
                            type="button"
                            aria-label="Cancel renaming"
                            title="Cancel"
                            onClick={cancelEditing}
                          >
                            <X size={17} />
                          </button>
                        </div>
                      ) : (
                        <div className="passkey-name-row">
                          <h4>{passkey.label || 'Unnamed passkey'}</h4>

                          <button
                            type="button"
                            aria-label="Rename passkey"
                            title="Rename passkey"
                            onClick={() => startEditing(passkey)}
                          >
                            <Pencil size={14} />
                          </button>
                        </div>
                      )}

                      <p>
                        {passkey.deviceType === 'multiDevice'
                          ? 'Synced passkey'
                          : 'Device-bound passkey'}
                        {' · '}
                        {passkey.backedUp ? 'Backed up' : 'Not backed up'}
                      </p>

                      <span>
                        Added {formatDate(passkey.createdAt)}
                        {' · '}
                        Last used {formatDate(passkey.lastUsedAt)}
                      </span>

                      <div className="passkey-status-row">
                        <span className="dashboard-passkey-active">
                          <span />
                          Active
                        </span>

                        {(passkey.transports || []).length > 0 && (
  <span className="passkey-transport">
    {passkey.transports.join(', ')}
  </span>
)}
                      </div>
                    </div>

                    <button
                      type="button"
                      className="passkey-revoke-button"
                      title="Revoke passkey"
                      aria-label={`Revoke ${passkey.label || 'passkey'}`}
                      disabled={isBusy || passkeys.length <= 1}
                      onClick={() => void handleRevoke(passkey)}
                    >
                      {isBusy ? (
                        <RefreshCw size={17} className="dashboard-spin" />
                      ) : (
                        <Trash2 size={17} />
                      )}
                    </button>
                  </article>
                );
              })}
            </div>
          )}

          <button
            type="button"
            className="dashboard-refresh-passkeys"
            onClick={() => void loadPasskeys()}
            disabled={loading || adding}
          >
            <RefreshCw
              size={14}
              className={loading ? 'dashboard-spin' : ''}
            />
            Refresh passkeys
          </button>
        </div>

        {message && (
          <div
            className={`dashboard-passkey-alert ${messageType}`}
            role="status"
          >
            {message}
          </div>
        )}
      </section>

      <section className="passkeys-security-note">
        <div>
          <ShieldCheck size={23} />
        </div>
        <section>
          <h3>Keep your account accessible.</h3>
          <p>
            Keep at least one passkey available. Revoking a passkey here
            removes its access to Unwind OFA, but does not delete the
            credential stored on your device or password manager.
          </p>
        </section>
        <KeyRound size={20} className="passkeys-note-key" />
      </section>
    </div>
  );
}

export default PasskeysPage;