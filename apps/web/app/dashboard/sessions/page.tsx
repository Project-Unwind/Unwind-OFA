'use client';

import { useCallback, useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import {
  Monitor,
  Smartphone,
  RefreshCw,
  ShieldCheck,
  LogOut,
  Trash2,
  Clock3,
  CalendarDays,
  AlertCircle,
  CheckCircle2,
} from 'lucide-react';

import { useAuth } from '../../../src/context/AuthContext';

import './sessions.css';

interface ManagedSession {
  id: string;
  createdAt: string;
  lastUsedAt: string | null;
  expiresAt: string;
  isCurrent: boolean;
}

interface SessionsResponse {
  success: boolean;
  message?: string;
  sessions?: ManagedSession[];
}

interface ActionResponse {
  success: boolean;
  message?: string;
  revokedCurrentSession?: boolean;
  revokedCount?: number;
}

function formatDate(value: string | null): string {
  if (!value) {
    return 'Not available';
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return 'Not available';
  }

  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  }).format(date);
}

export default function SessionsPage() {
  const router = useRouter();
  const { refreshSession } = useAuth();

  const [sessions, setSessions] = useState<ManagedSession[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [revokingAll, setRevokingAll] = useState(false);

  const loadSessions = useCallback(async () => {
    setLoading(true);
    setError('');

    try {
      const response = await fetch('/api/auth/sessions', {
        method: 'GET',
        credentials: 'include',
      });

      const result: SessionsResponse = await response.json();

      if (!response.ok || !result.success) {
        throw new Error(
          result.message || 'Unable to load your active sessions.',
        );
      }

      setSessions(result.sessions ?? []);
    } catch (loadError: unknown) {
      setError(
        loadError instanceof Error
          ? loadError.message
          : 'Unable to load your active sessions.',
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  async function handleRevokeSession(session: ManagedSession) {
    const confirmed = window.confirm(
      session.isCurrent
        ? 'Revoke this session? You will be signed out of this device.'
        : 'Revoke this session? That device will need to sign in again.',
    );

    if (!confirmed) {
      return;
    }

    setRevokingId(session.id);
    setError('');
    setNotice('');

    try {
      const response = await fetch(
        `/api/auth/sessions/${encodeURIComponent(session.id)}`,
        {
          method: 'DELETE',
          credentials: 'include',
        },
      );

      const result: ActionResponse = await response.json();

      if (!response.ok || !result.success) {
        throw new Error(
          result.message || 'Unable to revoke this session.',
        );
      }

      if (result.revokedCurrentSession) {
        await refreshSession();
        router.replace('/login');
        router.refresh();
        return;
      }

      setNotice('The selected session has been revoked.');
      await loadSessions();
    } catch (actionError: unknown) {
      setError(
        actionError instanceof Error
          ? actionError.message
          : 'Unable to revoke this session.',
      );
    } finally {
      setRevokingId(null);
    }
  }

  async function handleRevokeAll() {
    const confirmed = window.confirm(
      'Sign out of all devices? This will revoke every active session, including this device, and you will need to sign in again.',
    );

    if (!confirmed) {
      return;
    }

    setRevokingAll(true);
    setError('');
    setNotice('');

    try {
      const response = await fetch('/api/auth/sessions', {
        method: 'DELETE',
        credentials: 'include',
      });

      const result: ActionResponse = await response.json();

      if (!response.ok || !result.success) {
        throw new Error(
          result.message || 'Unable to sign out of all devices.',
        );
      }

      await refreshSession();
      router.replace('/login');
      router.refresh();
    } catch (actionError: unknown) {
      setError(
        actionError instanceof Error
          ? actionError.message
          : 'Unable to sign out of all devices.',
      );
    } finally {
      setRevokingAll(false);
    }
  }

  const currentSessionCount = sessions.filter(
    (session) => session.isCurrent,
  ).length;

  return (
    <main className="sessions-page">
      <header className="sessions-header">
        <span className="sessions-eyebrow">
          UNWIND OFA / ACCOUNT SECURITY
        </span>

        <h1>Active sessions</h1>

        <p>
          Review where your Unwind OFA account is signed in and
          revoke sessions you no longer recognize or use.
        </p>
      </header>

      <section className="sessions-security-banner">
        <div className="sessions-security-icon">
          <ShieldCheck size={24} />
        </div>

        <div>
          <h2>Your account, under your control.</h2>
          <p>
            Revoking a session immediately prevents that session
            from making further authenticated requests.
          </p>
        </div>
      </section>

      <section className="sessions-section">
        <div className="sessions-section-heading">
          <div>
            <span>SESSION MANAGEMENT</span>
            <h2>Your devices and sessions</h2>
          </div>

          <button
            type="button"
            className="sessions-refresh-button"
            onClick={() => void loadSessions()}
            disabled={loading || revokingAll || revokingId !== null}
          >
            <RefreshCw
              size={16}
              className={loading ? 'sessions-spin' : ''}
            />
            Refresh
          </button>
        </div>

        <div className="sessions-summary">
          <div>
            <span className="sessions-summary-count">
              {loading ? '—' : sessions.length}
            </span>
            <span>Active sessions</span>
          </div>

          <div>
            <span className="sessions-summary-count">
              {loading ? '—' : currentSessionCount}
            </span>
            <span>Current device</span>
          </div>
        </div>

        {error && (
          <div className="sessions-alert error" role="alert">
            <AlertCircle size={17} />
            <span>{error}</span>
          </div>
        )}

        {notice && (
          <div className="sessions-alert success" role="status">
            <CheckCircle2 size={17} />
            <span>{notice}</span>
          </div>
        )}

        {loading ? (
          <div className="sessions-empty">
            <RefreshCw size={25} className="sessions-spin" />
            <p>Loading your active sessions...</p>
          </div>
        ) : sessions.length === 0 ? (
          <div className="sessions-empty">
            <Monitor size={30} />
            <h3>No active sessions found</h3>
            <p>
              Your active sign-in sessions will appear here.
            </p>
          </div>
        ) : (
          <div className="sessions-list">
            {sessions.map((session) => (
              <article className="sessions-card" key={session.id}>
                <div className="sessions-device-icon">
                  {session.isCurrent ? (
                    <Monitor size={22} />
                  ) : (
                    <Smartphone size={22} />
                  )}
                </div>

                <div className="sessions-card-content">
                  <div className="sessions-card-heading">
                    <h3>
                      {session.isCurrent
                        ? 'This device'
                        : 'Other session'}
                    </h3>

                    {session.isCurrent && (
                      <span className="sessions-current-badge">
                        <span />
                        Current session
                      </span>
                    )}
                  </div>

                  <div className="sessions-metadata">
                    <span>
                      <CalendarDays size={14} />
                      Created: {formatDate(session.createdAt)}
                    </span>

                    <span>
                      <Clock3 size={14} />
                      Last session check: {formatDate(session.lastUsedAt)}
                    </span>

                    <span>
                      <Clock3 size={14} />
                      Expires: {formatDate(session.expiresAt)}
                    </span>
                  </div>
                </div>

                <button
                  type="button"
                  className="sessions-revoke-button"
                  onClick={() => void handleRevokeSession(session)}
                  disabled={
                    revokingAll ||
                    revokingId !== null
                  }
                  aria-label={`Revoke ${session.isCurrent ? 'current' : 'other'} session`}
                >
                  {revokingId === session.id ? (
                    <RefreshCw size={16} className="sessions-spin" />
                  ) : (
                    <Trash2 size={16} />
                  )}
                  Revoke
                </button>
              </article>
            ))}
          </div>
        )}
      </section>

      <section className="sessions-danger-zone">
        <div className="sessions-danger-icon">
          <LogOut size={21} />
        </div>

        <div className="sessions-danger-copy">
          <h3>Sign out of all devices</h3>
          <p>
            Revoke every active session, including this device.
            You will be redirected to the sign-in page.
          </p>
        </div>

        <button
          type="button"
          className="sessions-revoke-all-button"
          onClick={() => void handleRevokeAll()}
          disabled={
            loading ||
            sessions.length === 0 ||
            revokingAll ||
            revokingId !== null
          }
        >
          {revokingAll ? 'Signing out...' : 'Sign out all'}
        </button>
      </section>
    </main>
  );
}