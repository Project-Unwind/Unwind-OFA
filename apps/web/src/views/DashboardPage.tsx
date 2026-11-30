'use client';

import { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import {
  Fingerprint,
  ShieldCheck,
  ArrowUpRight,
  UserRound,
  KeyRound,
  LockKeyhole,
  Activity,
  AppWindow,
} from 'lucide-react';

import { useAuth } from '../context/AuthContext';
import './DashboardPage.css';

interface PasskeyResponse {
  success: boolean;
  passkeys?: unknown[];
  message?: string;
}

function DashboardPage() {
  const { user } = useAuth();
  const [passkeyCount, setPasskeyCount] = useState<number | null>(null);

  const loadPasskeyCount = useCallback(async () => {
    try {
      const response = await fetch('/api/auth/passkeys', {
        credentials: 'include',
      });

      const data: PasskeyResponse = await response.json();

      if (!response.ok || !data.success) {
        throw new Error(data.message || 'Unable to load passkeys.');
      }

      setPasskeyCount(data.passkeys?.length ?? 0);
    } catch (error: unknown) {
      console.error(
        'Unable to load passkey count:',
        error instanceof Error ? error.message : error,
      );
    }
  }, []);

  useEffect(() => {
    void loadPasskeyCount();
  }, [loadPasskeyCount]);

  return (
    <div className="dashboard-page">
      <header className="dashboard-header">
        <div>
          <span className="dashboard-eyebrow">
            UNWIND OFA / OVERVIEW
          </span>
          <h1>Your identity. Your control.</h1>
          <p>One identity. One secure ecosystem.</p>
        </div>
      </header>

      <section className="dashboard-welcome">
        <div className="dashboard-welcome-icon">
          <UserRound size={27} />
        </div>

        <div>
          <span>YOUR ACCOUNT</span>
          <h2>Welcome to Unwind OFA</h2>
          <p>{user?.email || 'Authenticated user'}</p>
        </div>
      </section>

      <section className="dashboard-section dashboard-security-overview">
        <div className="dashboard-section-heading">
          <span>SECURITY OVERVIEW</span>
          <h2>Your security at a glance.</h2>
        </div>

        <div className="dashboard-overview-grid">
          <article className="dashboard-overview-card">
            <div className="dashboard-overview-card-top">
              <span className="dashboard-overview-icon">
                <Fingerprint size={21} />
              </span>
              <span className="dashboard-overview-status">
                <span />
                Active
              </span>
            </div>

            <h3>Unwind Identity</h3>
            <p>Your central identity is ready to use.</p>
          </article>

          <article className="dashboard-overview-card">
            <div className="dashboard-overview-card-top">
              <span className="dashboard-overview-icon">
                <KeyRound size={21} />
              </span>
              <span className="dashboard-overview-count">
                {passkeyCount === null ? '—' : passkeyCount}
              </span>
            </div>

            <h3>Registered Passkeys</h3>
            <p>
              {passkeyCount === null
                ? 'Checking your registered devices...'
                : `${passkeyCount} ${passkeyCount === 1 ? 'device' : 'devices'} registered`}
            </p>
          </article>

          <article className="dashboard-overview-card">
            <div className="dashboard-overview-card-top">
              <span className="dashboard-overview-icon">
                <ShieldCheck size={21} />
              </span>
              <span className="dashboard-overview-status coming">
                In progress
              </span>
            </div>

            <h3>Security Center</h3>
            <p>Your security management workspace.</p>
          </article>
        </div>
      </section>

      <section className="dashboard-section dashboard-quick-access">
        <div className="dashboard-section-heading">
          <span>QUICK ACCESS</span>
          <h2>Where would you like to go?</h2>
        </div>

        <div className="dashboard-quick-grid">
          <Link
            href="/dashboard/passkeys"
            className="dashboard-quick-card"
          >
            <span className="dashboard-quick-icon">
              <Fingerprint size={22} />
            </span>
            <span className="dashboard-quick-copy">
              <strong>Manage Passkeys</strong>
              <small>Add, rename and revoke your authenticators.</small>
            </span>
            <ArrowUpRight size={18} />
          </Link>

          <Link
            href="/dashboard/security"
            className="dashboard-quick-card"
          >
            <span className="dashboard-quick-icon">
              <ShieldCheck size={22} />
            </span>
            <span className="dashboard-quick-copy">
              <strong>Security Center</strong>
              <small>Explore your account security controls.</small>
            </span>
            <ArrowUpRight size={18} />
          </Link>

          <Link
            href="/dashboard/profile"
            className="dashboard-quick-card"
          >
            <span className="dashboard-quick-icon">
              <UserRound size={22} />
            </span>
            <span className="dashboard-quick-copy">
              <strong>Your Profile</strong>
              <small>View your account information.</small>
            </span>
            <ArrowUpRight size={18} />
          </Link>

          <Link
            href="/dashboard/apps"
            className="dashboard-quick-card"
          >
            <span className="dashboard-quick-icon">
              <AppWindow size={22} />
            </span>
            <span className="dashboard-quick-copy">
              <strong>Unwind Connect</strong>
              <small>Explore connected applications.</small>
            </span>
            <ArrowUpRight size={18} />
          </Link>
        </div>
      </section>

      <section className="dashboard-section dashboard-security-message">
        <div className="dashboard-message-icon">
          <Activity size={23} />
        </div>

        <div>
          <span>BUILT AROUND YOUR PRIVACY</span>
          <h3>One identity. More control.</h3>
          <p>
            Unwind OFA brings your identity and authentication
            management together, with privacy minded design at its core.
          </p>
        </div>

        <LockKeyhole
          size={22}
          className="dashboard-message-decoration"
        />
      </section>
    </div>
  );
}

export default DashboardPage;