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