'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  ShieldCheck,
  KeyRound,
  Monitor,
  UserRound,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  CalendarDays,
  ArrowUpRight,
  LockKeyhole,
} from 'lucide-react';

import './security.css';

interface SecurityOverview {
  account: {
    createdAt: string;
    registrationComplete: boolean;
    emailVerified: boolean;
    disabled: boolean;
    emergencyLocked: boolean;
  };
  protection: {
    passkeyCount: number;
    activeSessionCount: number;
  };
}

interface SecurityOverviewResponse {
  success: boolean;
  message?: string;
  overview?: SecurityOverview;
}

function formatDate(value: string): string {
  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return 'Not available';
  }

  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'long',
  }).format(date);
}

export default function SecurityPage() {
  const [overview, setOverview] =
    useState<SecurityOverview | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError('');

    try {
      const response = await fetch(
        '/api/auth/security-overview',
        {
          method: 'GET',
          credentials: 'include',
          cache: 'no-store',
        },
      );

      const result: SecurityOverviewResponse =
        await response.json();

      if (!response.ok || !result.success || !result.overview) {
        throw new Error(
          result.message ||
            'Unable to retrieve your security overview.',
        );
      }

      setOverview(result.overview);
    } catch (loadError: unknown) {
      setError(
        loadError instanceof Error
          ? loadError.message
          : 'Unable to retrieve your security overview.',
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOverview();
  }, [loadOverview]);

  const account = overview?.account;
  const protection = overview?.protection;

  const accountProtected =
    Boolean(account?.registrationComplete) &&
    Boolean(account?.emailVerified) &&
    !account?.disabled &&
    !account?.emergencyLocked;

  return (
    <main className="security-page">
      <header className="security-header">
        <div>
          <span className="security-eyebrow">
            UNWIND OFA / ACCOUNT SECURITY
          </span>

          <h1>Security Center.</h1>

          <p>
            Understand your account protection and manage the
            security of your Unwind OFA identity.
          </p>
        </div>

        <button
          type="button"
          className="security-refresh-button"
          onClick={() => void loadOverview()}
          disabled={loading}
        >
          <RefreshCw
            size={16}
            className={loading ? 'security-spin' : ''}
          />
          Refresh
        </button>
      </header>

      {error && (
        <div className="security-alert error" role="alert">
          <AlertTriangle size={18} />
          <span>{error}</span>
          <button
            type="button"
            onClick={() => void loadOverview()}
          >
            Retry
          </button>
        </div>
      )}

      {loading && !overview ? (
        <div className="security-loading">
          <RefreshCw size={26} className="security-spin" />
          <p>Loading your security information...</p>
        </div>
      ) : overview ? (
        <>
          <section
            className={`security-overview-banner ${
              accountProtected ? 'protected' : 'attention'
            }`}
          >
            <div className="security-banner-icon">
              {accountProtected ? (
                <ShieldCheck size={27} />
              ) : (
                <AlertTriangle size={27} />
              )}
            </div>

            <div className="security-banner-copy">
              <span>ACCOUNT PROTECTION</span>

              <h2>
                {accountProtected
                  ? 'Your account is protected.'
                  : 'Your account needs attention.'}
              </h2>

              <p>
                {accountProtected
                  ? 'Your account is registered, your email is verified, and no account lock is active.'
                  : 'Review the account protection details below and address any outstanding issues.'}
              </p>
            </div>

            <div className="security-banner-status">
              {accountProtected ? (
                <>
                  <CheckCircle2 size={16} />
                  Protected
                </>
              ) : (
                <>
                  <AlertTriangle size={16} />
                  Attention required
                </>
              )}
            </div>
          </section>

          <section className="security-section">
            <div className="security-section-heading">
              <span>PROTECTION OVERVIEW</span>
              <h2>Your security at a glance</h2>
              <p>
                Current information retrieved from your OFA
                account.
              </p>
            </div>

            <div className="security-stats-grid">
              <article className="security-stat-card">
                <div className="security-stat-top">
                  <div className="security-stat-icon">
                    <KeyRound size={21} />
                  </div>

                  <span className="security-stat-label">
                    PASSKEYS
                  </span>
                </div>

                <strong className="security-stat-number">
                  {protection?.passkeyCount ?? 0}
                </strong>

                <h3>Registered passkeys</h3>

                <p>
                  Passkeys registered to protect your identity.
                </p>

                <Link
                  href="/dashboard/passkeys"
                  className="security-card-link"
                >
                  Manage passkeys
                  <ArrowUpRight size={15} />
                </Link>
              </article>

              <article className="security-stat-card">
                <div className="security-stat-top">
                  <div className="security-stat-icon">
                    <Monitor size={21} />
                  </div>

                  <span className="security-stat-label">
                    SESSIONS
                  </span>
                </div>

                <strong className="security-stat-number">
                  {protection?.activeSessionCount ?? 0}
                </strong>

                <h3>Active sessions</h3>

                <p>
                  Devices currently signed in to your account.
                </p>

                <Link
                  href="/dashboard/sessions"
                  className="security-card-link"
                >
                  Manage sessions
                  <ArrowUpRight size={15} />
                </Link>
              </article>

              <article className="security-stat-card">
                <div className="security-stat-top">
                  <div className="security-stat-icon">
                    <UserRound size={21} />
                  </div>

                  <span className="security-stat-label">
                    ACCOUNT
                  </span>
                </div>

                <strong className="security-stat-number security-stat-text">
                  {account?.registrationComplete
                    ? 'Complete'
                    : 'Pending'}
                </strong>

                <h3>Registration status</h3>

                <p>
                  Your Unwind OFA account registration status.
                </p>

                <Link
                  href="/dashboard/profile"
                  className="security-card-link"
                >
                  View profile
                  <ArrowUpRight size={15} />
                </Link>
              </article>
            </div>
          </section>

          <section className="security-section">
            <div className="security-section-heading">
              <span>ACCOUNT CHECKS</span>
              <h2>Protection status</h2>
              <p>
                Review the security conditions currently associated
                with your account.
              </p>
            </div>

            <div className="security-checks-panel">
              <div className="security-check-row">
                <div className="security-check-icon">
                  <LockKeyhole size={19} />
                </div>

                <div className="security-check-copy">
                  <h3>Email verification</h3>
                  <p>
                    {account?.emailVerified
                      ? 'Your email address has been verified.'
                      : 'Your email address has not been verified.'}
                  </p>
                </div>

                <span
                  className={`security-check-status ${
                    account?.emailVerified ? 'good' : 'warning'
                  }`}
                >
                  {account?.emailVerified ? (
                    <CheckCircle2 size={15} />
                  ) : (
                    <AlertTriangle size={15} />
                  )}
                  {account?.emailVerified
                    ? 'Verified'
                    : 'Not verified'}
                </span>
              </div>

              <div className="security-check-row">
                <div className="security-check-icon">
                  <ShieldCheck size={19} />
                </div>

                <div className="security-check-copy">
                  <h3>Account status</h3>
                  <p>
                    {account?.disabled
                      ? 'Your account is currently disabled.'
                      : 'Your account is not disabled.'}
                  </p>
                </div>

                <span
                  className={`security-check-status ${
                    account?.disabled ? 'danger' : 'good'
                  }`}
                >
                  {account?.disabled ? (
                    <XCircle size={15} />
                  ) : (
                    <CheckCircle2 size={15} />
                  )}
                  {account?.disabled ? 'Disabled' : 'Active'}
                </span>
              </div>

              <div className="security-check-row">
                <div className="security-check-icon">
                  <LockKeyhole size={19} />
                </div>

                <div className="security-check-copy">
                  <h3>Emergency lock</h3>
                  <p>
                    {account?.emergencyLocked
                      ? 'An emergency security lock is currently active.'
                      : 'No emergency security lock is currently active.'}
                  </p>
                </div>

                <span
                  className={`security-check-status ${
                    account?.emergencyLocked ? 'warning' : 'good'
                  }`}
                >
                  {account?.emergencyLocked ? (
                    <AlertTriangle size={15} />
                  ) : (
                    <CheckCircle2 size={15} />
                  )}
                  {account?.emergencyLocked ? 'Locked' : 'Not locked'}
                </span>
              </div>

              <div className="security-check-row">
                <div className="security-check-icon">
                  <CheckCircle2 size={19} />
                </div>

                <div className="security-check-copy">
                  <h3>Registration</h3>
                  <p>
                    {account?.registrationComplete
                      ? 'Your account registration has been completed.'
                      : 'Your account registration is incomplete.'}
                  </p>
                </div>

                <span
                  className={`security-check-status ${
                    account?.registrationComplete
                      ? 'good'
                      : 'warning'
                  }`}
                >
                  {account?.registrationComplete ? (
                    <CheckCircle2 size={15} />
                  ) : (
                    <AlertTriangle size={15} />
                  )}
                  {account?.registrationComplete
                    ? 'Complete'
                    : 'Incomplete'}
                </span>
              </div>

              <div className="security-check-row">
                <div className="security-check-icon">
                  <CalendarDays size={19} />
                </div>

                <div className="security-check-copy">
                  <h3>Account creation</h3>
                  <p>
                    Your Unwind OFA account was created on this
                    date.
                  </p>
                </div>

                <span className="security-check-date">
                  {account?.createdAt
                    ? formatDate(account.createdAt)
                    : 'Not available'}
                </span>
              </div>
            </div>
          </section>

          <section className="security-section">
            <div className="security-section-heading">
              <span>SECURITY MANAGEMENT</span>
              <h2>Manage your protection</h2>
              <p>
                Access the tools that help you maintain control
                over your account.
              </p>
            </div>

            <div className="security-actions-grid">
              <Link
                href="/dashboard/passkeys"
                className="security-action-card"
              >
                <div className="security-action-icon">
                  <KeyRound size={21} />
                </div>

                <div>
                  <h3>Passkey management</h3>
                  <p>
                    Add, rename, and revoke registered passkeys.
                  </p>
                </div>

                <ArrowUpRight size={17} />
              </Link>

              <Link
                href="/dashboard/sessions"
                className="security-action-card"
              >
                <div className="security-action-icon">
                  <Monitor size={21} />
                </div>

                <div>
                  <h3>Session management</h3>
                  <p>
                    Review signed-in devices and revoke sessions.
                  </p>
                </div>

                <ArrowUpRight size={17} />
              </Link>

              <Link
                href="/dashboard/profile"
                className="security-action-card"
              >
                <div className="security-action-icon">
                  <UserRound size={21} />
                </div>

                <div>
                  <h3>Account profile</h3>
                  <p>
                    Review your Unwind OFA account information.
                  </p>
                </div>

                <ArrowUpRight size={17} />
              </Link>
            </div>
          </section>

          <section className="security-privacy-note">
            <ShieldCheck size={22} />

            <div>
              <span>PRIVACY MINDED BY DESIGN</span>
              <h3>Your security information stays protected.</h3>
              <p>
                This overview displays account security summaries.
                It does not expose passkey credentials, session
                tokens, or recovery codes.
              </p>
            </div>
          </section>
        </>
      ) : (
        <div className="security-empty">
          <ShieldCheck size={30} />
          <h2>Security information unavailable</h2>
          <p>
            We couldn't retrieve your account security information.
            Please try again.
          </p>

          <button
            type="button"
            onClick={() => void loadOverview()}
          >
            Try again
          </button>
        </div>
      )}
    </main>
  );
}