'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  UserRound,
  Mail,
  CheckCircle2,
  AlertTriangle,
  CalendarDays,
  RefreshCw,
  ShieldCheck,
  KeyRound,
  Monitor,
  ArrowUpRight,
  Pencil,
  Save,
  X,
} from 'lucide-react';

import './profile.css';
import { startAuthentication } from '@simplewebauthn/browser';

interface Profile {
  displayName: string;
  email: string | null;
  emailVerified: boolean;
  createdAt: string | null;
}

interface ProfileResponse {
  success: boolean;
  message?: string;
  profile?: Profile;
}

interface EmailChangeOptionsResponse {
  success: boolean;
  message?: string;
  challengeId?: string;
  options?: Parameters<typeof startAuthentication>[0]['optionsJSON'];
}

interface EmailChangePasskeyResponse {
  success: boolean;
  message?: string;
  authorizationToken?: string;
  expiresAt?: string;
}

interface EmailChangeRequestResponse {
  success: boolean;
  message?: string;
}

function formatDate(value: string | null): string {
  if (!value) return 'Not available';

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return 'Not available';
  }

  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'long',
  }).format(date);
}

export default function ProfilePage() {
  const [profile, setProfile] = useState<Profile | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [editingName, setEditingName] = useState(false);
  const [displayName, setDisplayName] = useState('');
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState('');
  const [saveError, setSaveError] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [emailChangeBusy, setEmailChangeBusy] = useState(false);
  const [emailChangeMessage, setEmailChangeMessage] = useState('');
  const [emailChangeError, setEmailChangeError] = useState('');

  const loadProfile = useCallback(async () => {
    setLoading(true);
    setError('');

    try {
      const response = await fetch('/api/auth/profile', {
        method: 'GET',
        credentials: 'include',
        cache: 'no-store',
      });

      const result: ProfileResponse = await response.json();

      if (!response.ok || !result.success || !result.profile) {
        throw new Error(
          result.message || 'Unable to retrieve your profile.',
        );
      }

      setProfile(result.profile);
      setDisplayName(result.profile.displayName);
    } catch (loadError: unknown) {
      setError(
        loadError instanceof Error
          ? loadError.message
          : 'Unable to retrieve your profile.',
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadProfile();
  }, [loadProfile]);

  const startEditing = () => {
    if (!profile) return;

    setDisplayName(profile.displayName);
    setSaveMessage('');
    setSaveError('');
    setEditingName(true);
  };

  const cancelEditing = () => {
    setDisplayName(profile?.displayName ?? '');
    setSaveError('');
    setEditingName(false);
  };

  const saveDisplayName = async () => {
    const trimmedName = displayName.trim();

    if (trimmedName.length < 2 || trimmedName.length > 60) {
      setSaveError('Display name must be between 2 and 60 characters.');
      return;
    }

    if (trimmedName === profile?.displayName) {
      setEditingName(false);
      setSaveError('');
      return;
    }

    setSaving(true);
    setSaveError('');
    setSaveMessage('');

    try {
      const response = await fetch('/api/auth/profile', {
        method: 'PATCH',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          displayName: trimmedName,
        }),
      });

      const result: ProfileResponse = await response.json();

      if (!response.ok || !result.success || !result.profile) {
        throw new Error(
          result.message || 'Unable to update your display name.',
        );
      }

      setProfile(result.profile);
      setDisplayName(result.profile.displayName);
      setEditingName(false);
      setSaveMessage('Your display name has been updated.');
    } catch (updateError: unknown) {
      setSaveError(
        updateError instanceof Error
          ? updateError.message
          : 'Unable to update your display name.',
      );
    } finally {
      setSaving(false);
    }
  };

const requestEmailChange = async () => {
  const normalizedEmail = newEmail.trim().toLowerCase();

  if (!normalizedEmail) {
    setEmailChangeError('Please enter your new email address.');
    return;
  }

  if (
    normalizedEmail.length > 254 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)
  ) {
    setEmailChangeError('Please enter a valid email address.');
    return;
  }

  if (
    normalizedEmail === profile?.email?.trim().toLowerCase()
  ) {
    setEmailChangeError(
      'This is already your current email address.'
    );
    return;
  }

  setEmailChangeBusy(true);
  setEmailChangeError('');
  setEmailChangeMessage('');

  try {
    // Step 1: Request passkey authentication options.
    const optionsResponse = await fetch(
      '/api/auth/email-change/passkey/options',
      {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
        },
        cache: 'no-store',
      }
    );

    const optionsResult: EmailChangeOptionsResponse =
      await optionsResponse.json();

    if (
      !optionsResponse.ok ||
      !optionsResult.success ||
      !optionsResult.options ||
      !optionsResult.challengeId
    ) {
      throw new Error(
        optionsResult.message ||
        'Unable to prepare passkey verification.'
      );
    }

    // Step 2: Authenticate using the account's registered passkey.
    const authenticationResponse = await startAuthentication({
      optionsJSON: optionsResult.options,
    });

    // Step 3: Verify the passkey assertion with the backend.
    const verificationResponse = await fetch(
      '/api/auth/email-change/passkey/verify',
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
      }
    );

    const verificationResult: EmailChangePasskeyResponse =
      await verificationResponse.json();

    if (
      !verificationResponse.ok ||
      !verificationResult.success ||
      !verificationResult.authorizationToken
    ) {
      throw new Error(
        verificationResult.message ||
        'Passkey verification failed.'
      );
    }

    // Keep the short-lived authorization token in local memory only.
    const authorizationToken =
      verificationResult.authorizationToken;

    // Step 4: Request the email change using the passkey authorization.
    const requestResponse = await fetch(
      '/api/auth/email-change/request',
      {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
        },
        cache: 'no-store',
        body: JSON.stringify({
          newEmail: normalizedEmail,
          authorizationToken,
        }),
      }
    );

    const requestResult: EmailChangeRequestResponse =
      await requestResponse.json();

    if (!requestResponse.ok || !requestResult.success) {
      throw new Error(
        requestResult.message ||
        'Unable to request your email change.'
      );
    }

    setNewEmail('');
    setEmailChangeMessage(
      requestResult.message ||
      'A verification link has been sent to your new email address.'
    );
  } catch (error: unknown) {
    if (
      error instanceof Error &&
      error.name === 'NotAllowedError'
    ) {
      setEmailChangeError(
        'Passkey verification was cancelled or not completed.'
      );
    } else {
      setEmailChangeError(
        error instanceof Error
          ? error.message
          : 'Unable to complete your email-change request.'
      );
    }
  } finally {
    setEmailChangeBusy(false);
  }
};

  return (
    <main className="profile-page">
      <header className="profile-header">
        <div>
          <span className="profile-eyebrow">
            UNWIND OFA / ACCOUNT PROFILE
          </span>

          <h1>Your profile.</h1>

          <p>
            Manage and review the identity information associated
            with your Unwind OFA account.
          </p>
        </div>

        <button
          type="button"
          className="profile-refresh-button"
          onClick={() => void loadProfile()}
          disabled={loading || saving}
        >
          <RefreshCw
            size={16}
            className={loading ? 'profile-spin' : ''}
          />
          Refresh
        </button>
      </header>

      {error && (
        <div className="profile-alert" role="alert">
          <AlertTriangle size={18} />
          <span>{error}</span>

          <button
            type="button"
            onClick={() => void loadProfile()}
          >
            Retry
          </button>
        </div>
      )}

      {loading && !profile ? (
        <div className="profile-loading">
          <RefreshCw size={26} className="profile-spin" />
          <p>Loading your account profile...</p>
        </div>
      ) : profile ? (
        <>
          <section className="profile-identity-banner">
            <div className="profile-avatar">
              <UserRound size={30} />
            </div>

            <div className="profile-identity-copy">
              <span>ACCOUNT IDENTITY</span>
              <h2>{profile.displayName}</h2>
              <p>Your registered Unwind OFA identity.</p>
            </div>

            <div
              className={`profile-verification-badge ${
                profile.emailVerified ? 'verified' : 'unverified'
              }`}
            >
              {profile.emailVerified ? (
                <CheckCircle2 size={16} />
              ) : (
                <AlertTriangle size={16} />
              )}

              {profile.emailVerified ? 'Verified account' : 'Email unverified'}
            </div>
          </section>

          <section className="profile-section">
            <div className="profile-section-heading">
              <span>PERSONAL INFORMATION</span>
              <h2>Your account details</h2>
              <p>
                The identity information currently associated with
                your account.
              </p>
            </div>

            <div className="profile-details-panel">
              <article className="profile-detail-row">
                <div className="profile-detail-icon">
                  <UserRound size={20} />
                </div>

                <div className="profile-detail-copy">
                  <span>DISPLAY NAME</span>

                  {editingName ? (
                    <div className="profile-name-editor">
                      <input
                        type="text"
                        value={displayName}
                        onChange={(event) => {
                          setDisplayName(event.target.value);
                          setSaveError('');
                          setSaveMessage('');
                        }}
                        maxLength={60}
                        minLength={2}
                        autoComplete="name"
                        aria-label="Display name"
                        disabled={saving}
                        autoFocus
                      />

                      <span className="profile-character-count">
                        {displayName.length}/60
                      </span>

                      <div className="profile-editor-actions">
                        <button
                          type="button"
                          className="profile-save-button"
                          onClick={() => void saveDisplayName()}
                          disabled={saving}
                        >
                          {saving ? (
                            <RefreshCw size={15} className="profile-spin" />
                          ) : (
                            <Save size={15} />
                          )}
                          {saving ? 'Saving...' : 'Save'}
                        </button>

                        <button
                          type="button"
                          className="profile-cancel-button"
                          onClick={cancelEditing}
                          disabled={saving}
                        >
                          <X size={15} />
                          Cancel
                        </button>
                      </div>

                      {saveError && (
                        <p className="profile-save-error" role="alert">
                          {saveError}
                        </p>
                      )}
                    </div>
                  ) : (
                    <>
                      <h3>{profile.displayName || 'Not available'}</h3>
                      <p>Your registered account display name.</p>

                      <button
                        type="button"
                        className="profile-edit-button"
                        onClick={startEditing}
                      >
                        <Pencil size={14} />
                        Edit name
                      </button>
                    </>
                  )}
                </div>
              </article>

              {saveMessage && (
                <div className="profile-save-success" role="status">
                  <CheckCircle2 size={16} />
                  {saveMessage}
                </div>
              )}

              <article className="profile-detail-row">
                <div className="profile-detail-icon">
                  <Mail size={20} />
                </div>

                <div className="profile-detail-copy">
                  <span>EMAIL ADDRESS</span>
                  <h3>{profile.email || 'Not available'}</h3>
                  <p>
                    Your email address associated with Unwind OFA.
                  </p>
                </div>

                <div
                  className={`profile-detail-status ${
                    profile.emailVerified ? 'good' : 'warning'
                  }`}
                >
                  {profile.emailVerified ? (
                    <CheckCircle2 size={15} />
                  ) : (
                    <AlertTriangle size={15} />
                  )}

                  {profile.emailVerified ? 'Verified' : 'Not verified'}
                </div>
              </article>

<article className="profile-detail-row profile-email-change-row">
  <div className="profile-detail-icon">
    <ShieldCheck size={20} />
  </div>

  <div className="profile-detail-copy">
    <span>CHANGE EMAIL ADDRESS</span>

    <h3>Update your account email</h3>

    <p>
      Verify your identity with your registered passkey before
      requesting an email address change.
    </p>

    <div className="profile-email-change-form">
      <input
        type="email"
        value={newEmail}
        onChange={(event) => {
          setNewEmail(event.target.value);
          setEmailChangeError('');
          setEmailChangeMessage('');
        }}
        placeholder="Enter your new email address"
        autoComplete="email"
        maxLength={254}
        disabled={emailChangeBusy}
        aria-label="New email address"
      />

      <button
        type="button"
        className="profile-email-change-button"
        onClick={() => void requestEmailChange()}
        disabled={emailChangeBusy || !newEmail.trim()}
      >
        {emailChangeBusy ? (
          <>
            <RefreshCw size={15} className="profile-spin" />
            Verifying...
          </>
        ) : (
          <>
            <KeyRound size={15} />
            Verify with passkey
          </>
        )}
      </button>
    </div>

    {emailChangeError && (
      <p className="profile-email-change-error" role="alert">
        <AlertTriangle size={15} />
        {emailChangeError}
      </p>
    )}

    {emailChangeMessage && (
      <p className="profile-email-change-success" role="status">
        <CheckCircle2 size={15} />
        {emailChangeMessage}
      </p>
    )}

    <p className="profile-email-change-note">
      Your current email remains active until the new address
      has been successfully verified.
    </p>
  </div>
</article>

              <article className="profile-detail-row">
                <div className="profile-detail-icon">
                  <CalendarDays size={20} />
                </div>

                <div className="profile-detail-copy">
                  <span>ACCOUNT CREATED</span>
                  <h3>{formatDate(profile.createdAt)}</h3>
                  <p>
                    The date your Unwind OFA account was created.
                  </p>
                </div>
              </article>
            </div>
          </section>

          <section className="profile-section">
            <div className="profile-section-heading">
              <span>ACCOUNT MANAGEMENT</span>
              <h2>Manage your identity</h2>
              <p>
                Access the security tools associated with your
                Unwind OFA account.
              </p>
            </div>

            <div className="profile-actions-grid">
              <Link
                href="/dashboard/security"
                className="profile-action-card"
              >
                <div className="profile-action-icon">
                  <ShieldCheck size={21} />
                </div>

                <div>
                  <h3>Security Center</h3>
                  <p>
                    Review your account protection and security
                    status.
                  </p>
                </div>

                <ArrowUpRight size={17} />
              </Link>

              <Link
                href="/dashboard/passkeys"
                className="profile-action-card"
              >
                <div className="profile-action-icon">
                  <KeyRound size={21} />
                </div>

                <div>
                  <h3>Passkey management</h3>
                  <p>
                    Manage the passkeys protecting your identity.
                  </p>
                </div>

                <ArrowUpRight size={17} />
              </Link>

              <Link
                href="/dashboard/sessions"
                className="profile-action-card"
              >
                <div className="profile-action-icon">
                  <Monitor size={21} />
                </div>

                <div>
                  <h3>Session management</h3>
                  <p>
                    Review devices currently signed in to your
                    account.
                  </p>
                </div>

                <ArrowUpRight size={17} />
              </Link>
            </div>
          </section>

          <section className="profile-privacy-note">
            <ShieldCheck size={22} />

            <div>
              <span>PRIVACY MINDED BY DESIGN</span>
              <h3>Your identity information stays protected.</h3>
              <p>
                Your profile is retrieved through your authenticated
                session. This page does not expose passkey
                credentials, session tokens, or recovery codes.
              </p>
            </div>
          </section>
        </>
      ) : (
        <div className="profile-empty">
          <UserRound size={30} />
          <h2>Profile information unavailable</h2>
          <p>
            We couldn't retrieve your account information.
            Please try again.
          </p>

          <button
            type="button"
            onClick={() => void loadProfile()}
          >
            Try again
          </button>
        </div>
      )}
    </main>
  );
}