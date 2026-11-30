'use client';

import {
  Fingerprint,
  LockKeyhole,
  ShieldCheck,
  ArrowUpRight,
  UserRound,
} from 'lucide-react';

import { useAuth } from '../context/AuthContext';
import './DashboardPage.css';

function DashboardPage() {
  const { user } = useAuth();

  return (
    <div className="dashboard-page">
      <header className="dashboard-header">
        <div>
          <span className="dashboard-eyebrow">UNWIND OFA / OVERVIEW</span>
          <h1>Your security hub.</h1>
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

      <section className="dashboard-section">
        <div className="dashboard-section-heading">
          <span>YOUR ECOSYSTEM</span>
          <h2>Everything connected to your identity.</h2>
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

      <section className="dashboard-section dashboard-overview-note">
        <div className="dashboard-section-heading">
          <span>YOUR SECURITY</span>
          <h2>Built around your identity.</h2>
        </div>

        <div className="dashboard-overview-panel">
          <div className="dashboard-overview-panel-icon">
            <ShieldCheck size={24} />
          </div>

          <div>
            <h3>Your account, your control.</h3>
            <p>
              Manage your passkeys, review security controls and manage
              connected applications from the navigation.
            </p>
          </div>

          <ArrowUpRight size={19} className="dashboard-overview-arrow" />
        </div>
      </section>
    </div>
  );
}

export default DashboardPage;