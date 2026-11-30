'use client';

import { useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import {
  LayoutDashboard,
  Fingerprint,
  ShieldCheck,
  UserRound,
  Settings,
  LogOut,
  Menu,
  X,
  Hexagon,
  LockKeyhole,
  AppWindow,
  CheckCircle2,
  Clock3,
  Monitor,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

import './DashboardSidebar.css';

import Image from 'next/image';

const navigation = [
  { label: 'Overview', href: '/dashboard', icon: LayoutDashboard },
  { label: 'Passkey Manager', href: '/dashboard/passkeys', icon: Fingerprint },
  { label: 'Sessions', href: '/dashboard/sessions', icon: Monitor },
  { label: 'Security', href: '/dashboard/security', icon: ShieldCheck },
];

const accountNavigation = [
  { label: 'Profile', href: '/dashboard/profile', icon: UserRound },
  { label: 'Settings', href: '/dashboard/settings', icon: Settings },
];

const ecosystemNavigation = [
  {
    label: 'Unwind Identity',
    href: '/dashboard',
    icon: Fingerprint,
    status: 'Active',
    available: true,
  },
  {
    label: 'Unwind Vault',
    href: '/dashboard/vault',
    icon: LockKeyhole,
    status: 'Coming soon',
    available: false,
  },
  {
    label: 'Unwind Connect',
    href: '/dashboard/apps',
    icon: AppWindow,
    status: 'Coming soon',
    available: false,
  },
];

export default function DashboardSidebar() {
  const pathname = usePathname();
  const { signOut } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  async function handleSignOut() {
    try {
      await signOut();
    } catch (error: unknown) {
      console.error(
        'Sign out failed:',
        error instanceof Error ? error.message : error,
      );
    }
  }

  function isActive(href: string) {
    if (href === '/dashboard') {
      return pathname === href;
    }

    return pathname === href || pathname.startsWith(`${href}/`);
  }

  function renderNavigation(
    items: typeof navigation | typeof accountNavigation,
  ) {
    return items.map(({ label, href, icon: Icon }) => (
      <Link
        key={href}
        href={href}
        className={`dashboard-nav-link ${isActive(href) ? 'active' : ''}`}
        aria-current={isActive(href) ? 'page' : undefined}
        onClick={() => setMobileOpen(false)}
      >
        <Icon size={19} strokeWidth={1.8} />
        <span>{label}</span>
      </Link>
    ));
  }

  return (
    <>
      <button
        type="button"
        className="dashboard-mobile-toggle"
        onClick={() => setMobileOpen((open) => !open)}
        aria-label={mobileOpen ? 'Close navigation' : 'Open navigation'}
        aria-expanded={mobileOpen}
      >
        {mobileOpen ? <X size={21} /> : <Menu size={21} />}
      </button>

      {mobileOpen && (
        <button
          type="button"
          className="dashboard-sidebar-backdrop"
          aria-label="Close navigation"
          onClick={() => setMobileOpen(false)}
        />
      )}

      <aside
        className={`dashboard-sidebar ${mobileOpen ? 'mobile-open' : ''}`}
      >
        <Link
          href="/dashboard"
          className="dashboard-brand"
          onClick={() => setMobileOpen(false)}
        >
          <span className="dashboard-brand-icon">
  <Image
    src="/unwind-ofa-logo.png"
    alt="Unwind OFA"
    width={42}
    height={42}
    priority
  />
</span>

          <span className="dashboard-brand-copy">
            <strong>UNWIND OFA</strong>
            <small>ONE FOR ALL</small>
          </span>
        </Link>

        <div className="dashboard-sidebar-divider" />

        <nav className="dashboard-navigation" aria-label="Main navigation">
          <span className="dashboard-nav-heading">WORKSPACE</span>
          {renderNavigation(navigation)}

          <span className="dashboard-nav-heading ecosystem-heading">
            UNWIND ECOSYSTEM
          </span>

          <div className="dashboard-ecosystem-list">
            {ecosystemNavigation.map(
              ({ label, href, icon: Icon, status, available }) => (
                <Link
                  key={label}
                  href={href}
                  className={`dashboard-ecosystem-link ${
                    isActive(href) ? 'active' : ''
                  }`}
                  onClick={() => setMobileOpen(false)}
                >
                  <Icon size={17} strokeWidth={1.8} />

                  <span className="dashboard-ecosystem-copy">
                    <strong>{label}</strong>
                    <small>{status}</small>
                  </span>

                  {available ? (
                    <CheckCircle2
                      size={14}
                      className="ecosystem-active-icon"
                    />
                  ) : (
                    <Clock3
                      size={13}
                      className="ecosystem-coming-icon"
                    />
                  )}
                </Link>
              ),
            )}
          </div>

          <span className="dashboard-nav-heading account-heading">
            ACCOUNT
          </span>
          {renderNavigation(accountNavigation)}
        </nav>

        <div className="dashboard-sidebar-bottom">
          <div className="dashboard-sidebar-tagline">
            <ShieldCheck size={16} />
            <span>Privacy minded by design.</span>
          </div>

          <button
            type="button"
            className="dashboard-sidebar-signout"
            onClick={handleSignOut}
          >
            <LogOut size={18} />
            <span>Sign out</span>
          </button>

          <p className="dashboard-sidebar-version">
            UNWIND OFA · IDENTITY
          </p>
        </div>
      </aside>
    </>
  );
}