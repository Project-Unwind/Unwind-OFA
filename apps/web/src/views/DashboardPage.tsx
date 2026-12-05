'use client';

import { useCallback, useEffect, useState, type PointerEvent } from 'react';
import Link from 'next/link';
import {
  Fingerprint,
  ShieldCheck,
  ArrowRight,
  ArrowUpRight,
  UserRound,
  LockKeyhole,
  AppWindow,
  Monitor,
  Settings,
  Check,
} from 'lucide-react';

import { useAuth } from '../context/AuthContext';
import { ModelViewer } from '../components/ModelStage';

// Old stylesheet stays imported: the Passkey Manager page and others still use
// the .dashboard-passkey-* classes defined in it.
import './DashboardPage.css';
import './DashboardPage.css';

/* ------------------------------------------------------------------ */
/*  3D models (files live in apps/web/public/models)                   */
/*  Tweak `rotation` [x, y, z in degrees] and `zoom` if a model        */
/*  looks off-angle or too small/large in its slot.                    */
/* ------------------------------------------------------------------ */
const MODELS = {
  reactor: {
    src: '/models/gimbal_arc_reactor.glb',
    rotation: [14, 0, 0] as [number, number, number],
    zoom: 1.05,
  },
  scanner: {
    src: '/models/u_ofa_fingerprint_scanner.glb',
    rotation: [-4, -22, 0] as [number, number, number],
    zoom: 1.25,
  },
  tablet: {
    src: '/models/u_ofa_tablet.glb',
    rotation: [6, -26, 0] as [number, number, number],
    zoom: 1.15,
  },
};

interface PasskeyResponse {
  success: boolean;
  passkeys?: unknown[];
  message?: string;
}

const ecosystem = [
  {
    label: 'Security Center',
    href: '/dashboard/security',
    icon: ShieldCheck,
    text: 'Your security controls, in one workspace.',
    status: 'In progress',
    tone: 'amber',
  },
  {
    label: 'Unwind Vault',
    href: '/dashboard/vault',
    icon: LockKeyhole,
    text: 'A protected space inside your identity.',
    status: 'Active',
    tone: 'violet',
  },
  {
    label: 'Unwind Connect',
    href: '/dashboard/apps',
    icon: AppWindow,
    text: 'One sign-in for every connected app.',
    status: 'Coming soon',
    tone: 'blue',
  },
  {
    label: 'Profile',
    href: '/dashboard/profile',
    icon: UserRound,
    text: 'Your account information.',
    status: 'Account',
    tone: 'teal',
  },
];

const ticker = [
  'PASSKEY-FIRST',
  'PHISHING-RESISTANT',
  'NO PASSWORDS TO LEAK',
  'ONE IDENTITY',
  'YOU STAY IN CONTROL',
  'PRIVACY MINDED BY DESIGN',
];

function spotlight(event: PointerEvent<HTMLElement>) {
  const rect = event.currentTarget.getBoundingClientRect();
  event.currentTarget.style.setProperty('--mx', `${event.clientX - rect.left}px`);
  event.currentTarget.style.setProperty('--my', `${event.clientY - rect.top}px`);
}

function DashboardPage() {
  const { user } = useAuth();
  const [passkeyCount, setPasskeyCount] = useState<number | null>(null);
  const [passkeyError, setPasskeyError] = useState(false);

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
      setPasskeyError(false);
    } catch (error: unknown) {
      setPasskeyError(true);
      console.error(
        'Unable to load passkey count:',
        error instanceof Error ? error.message : error,
      );
    }
  }, []);

  useEffect(() => {
    void loadPasskeyCount();
  }, [loadPasskeyCount]);

  const displayName = user?.email?.split('@')[0] || 'there';

  /* Readiness is derived only from data we really have: the passkey count. */
  const steps = [
    { label: 'Identity created', done: true },
    { label: 'First passkey registered', done: (passkeyCount ?? 0) >= 1 },
    { label: 'Backup passkey registered', done: (passkeyCount ?? 0) >= 2 },
  ];
  const doneCount = steps.filter((step) => step.done).length;
  const readiness = passkeyCount === null ? 0 : Math.round((doneCount / steps.length) * 100);

  const RING_RADIUS = 52;
  const RING_LENGTH = 2 * Math.PI * RING_RADIUS;

  let readinessMessage = 'Checking your registered devices…';
  if (passkeyError) readinessMessage = 'We couldn’t load your passkeys right now.';
  else if (passkeyCount === 0)
    readinessMessage = 'Register a passkey to unlock passwordless sign-in.';
  else if (passkeyCount === 1)
    readinessMessage = 'Add a second device so you’re never locked out.';
  else if (passkeyCount !== null)
    readinessMessage = 'Backup coverage is in place. Well done.';

  const countLabel = passkeyCount === null ? (passkeyError ? '!' : '—') : passkeyCount;

  return (
    <div className="ud">
      <div className="ud-bg" aria-hidden="true" />

      {/* ============================ HERO ============================ */}
      <section className="ud-hero ud-rise" style={{ ['--i' as string]: 0 }}>
        <div className="ud-hero-copy">
          <span className="ud-eyebrow">
            <i className="ud-live" /> UNWIND OFA · SECURE SESSION
          </span>

          <h1>
            Your identity,
            <br />
            <em>under your command.</em>
          </h1>

          <p className="ud-hero-lead">
            Welcome back, <strong>{displayName}</strong>. Manage the devices,
            sessions and spaces that make up your Unwind identity — all from
            one place.
          </p>

          <div className="ud-hero-actions">
            <Link href="/dashboard/passkeys" className="ud-btn ud-btn--solid">
              <Fingerprint size={17} />
              Passkey Manager
            </Link>
            <Link href="/dashboard/sessions" className="ud-btn ud-btn--ghost">
              <Monitor size={17} />
              Sessions
            </Link>
          </div>

          <dl className="ud-stats">
            <div>
              <dt>Passkeys</dt>
              <dd>{countLabel}</dd>
            </div>
            <div>
              <dt>Identity</dt>
              <dd className="ud-ok">Active</dd>
            </div>
            <div>
              <dt>Vault</dt>
              <dd className="ud-ok">Active</dd>
            </div>
          </dl>
        </div>

        <div className="ud-hero-stage">
          <span className="ud-corner ud-corner--tl" />
          <span className="ud-corner ud-corner--tr" />
          <span className="ud-corner ud-corner--bl" />
          <span className="ud-corner ud-corner--br" />

          <ModelViewer
            src={MODELS.reactor.src}
            rotation={MODELS.reactor.rotation}
            zoom={MODELS.reactor.zoom}
            tilt={0.45}
            label="Animated arc reactor, the core of your Unwind identity"
            fallback={<Fingerprint size={64} />}
          />

          <span className="ud-stage-tag ud-stage-tag--a">
            <i className="ud-live" /> IDENTITY CORE · ONLINE
          </span>
          <span className="ud-stage-tag ud-stage-tag--b">
            ONE FOR ALL
          </span>
        </div>
      </section>

      {/* ========================= READINESS ========================= */}
      <section className="ud-readiness ud-rise" style={{ ['--i' as string]: 1 }}>
        <div className="ud-ring" aria-label={`Security readiness ${readiness} percent`}>
          <svg viewBox="0 0 120 120" width="120" height="120">
            <circle cx="60" cy="60" r={RING_RADIUS} className="ud-ring-track" />
            <circle
              cx="60"
              cy="60"
              r={RING_RADIUS}
              className="ud-ring-value"
              strokeDasharray={RING_LENGTH}
              strokeDashoffset={RING_LENGTH * (1 - readiness / 100)}
            />
          </svg>
          <div className="ud-ring-label">
            <strong>{passkeyCount === null ? '—' : `${readiness}%`}</strong>
            <span>READY</span>
          </div>
        </div>

        <div className="ud-readiness-main">
          <span className="ud-kicker">PASSKEY READINESS</span>
          <h2>{readinessMessage}</h2>

          <ul className="ud-steps">
            {steps.map((step) => (
              <li
                key={step.label}
                className={passkeyCount !== null && step.done ? 'done' : ''}
              >
                <span className="ud-step-dot">
                  <Check size={11} strokeWidth={3} />
                </span>
                {step.label}
              </li>
            ))}
          </ul>
        </div>

        <Link href="/dashboard/passkeys" className="ud-readiness-link">
          Improve <ArrowUpRight size={16} />
        </Link>
      </section>

      {/* ===================== TWO HERO FEATURES ===================== */}
      <section className="ud-features">
        {/* ---- Passkey Manager + fingerprint scanner ---- */}
        <article
          className="ud-card ud-feature ud-tone-teal ud-rise"
          style={{ ['--i' as string]: 2 }}
          onPointerMove={spotlight}
        >
          <div className="ud-feature-copy">
            <span className="ud-tag">
              <Fingerprint size={14} /> 01 · AUTHENTICATORS
            </span>
            <h2>Passkey Manager</h2>
            <p>
              Add, rename and revoke the devices that unlock your identity. No
              passwords, nothing to phish.
            </p>

            <Link href="/dashboard/passkeys" className="ud-btn ud-btn--solid">
              Open Passkey Manager <ArrowRight size={16} />
            </Link>
          </div>

          <div className="ud-feature-model">
            <ModelViewer
              src={MODELS.scanner.src}
              rotation={MODELS.scanner.rotation}
              zoom={MODELS.scanner.zoom}
              tilt={0.5}
              label="Animated fingerprint scanner"
              fallback={<Fingerprint size={56} />}
            />
          </div>
        </article>

        {/* ---- Sessions + tablet ---- */}
        <article
          className="ud-card ud-feature ud-tone-blue ud-rise"
          style={{ ['--i' as string]: 3 }}
          onPointerMove={spotlight}
        >
          <div className="ud-feature-copy">
            <span className="ud-tag">
              <Monitor size={14} /> 02 · ACTIVITY
            </span>
            <h2>Sessions</h2>
            <p>
              Review where your account is signed in and keep an eye on every
              device that has access.
            </p>

            <Link href="/dashboard/sessions" className="ud-btn ud-btn--solid">
              Open Sessions <ArrowRight size={16} />
            </Link>
          </div>

          <div className="ud-feature-model">
            <ModelViewer
              src={MODELS.tablet.src}
              rotation={MODELS.tablet.rotation}
              zoom={MODELS.tablet.zoom}
              tilt={0.5}
              rim={0x7aa2ff}
              label="Animated Unwind OFA tablet showing a security dashboard"
              fallback={<Monitor size={56} />}
            />
          </div>
        </article>
      </section>

      {/* ======================== ECOSYSTEM ======================== */}
      <section className="ud-ecosystem">
        <div className="ud-section-head ud-rise" style={{ ['--i' as string]: 4 }}>
          <span className="ud-kicker">THE UNWIND ECOSYSTEM</span>
          <h2>Everything connected to you.</h2>
        </div>

        <div className="ud-tiles">
          {ecosystem.map(({ label, href, icon: Icon, text, status, tone }, index) => (
            <Link
              key={label}
              href={href}
              className={`ud-card ud-tile ud-tone-${tone} ud-rise`}
              style={{ ['--i' as string]: 5 + index }}
              onPointerMove={spotlight}
            >
              <span className="ud-tile-top">
                <span className="ud-tile-icon">
                  <Icon size={20} />
                </span>
                <span
                  className={`ud-pill ${status === 'Coming soon' ? 'ud-pill--muted' : ''}`}
                >
                  {status}
                </span>
              </span>

              <strong>{label}</strong>
              <small>{text}</small>

              <ArrowUpRight size={18} className="ud-tile-arrow" />
            </Link>
          ))}
        </div>
      </section>

      {/* ========================= FOOTER ========================= */}
      <section className="ud-footer ud-rise" style={{ ['--i' as string]: 9 }}>
        <div className="ud-ticker" aria-hidden="true">
          <div className="ud-ticker-track">
            {[0, 1].map((copy) => (
              <div className="ud-ticker-group" key={copy}>
                {ticker.map((item) => (
                  <span key={`${copy}-${item}`}>
                    {item} <b>/</b>
                  </span>
                ))}
              </div>
            ))}
          </div>
        </div>

        <div className="ud-footer-row">
          <p>
            Unwind OFA brings your identity and authentication together, built
            around your privacy.
          </p>
          <Link href="/dashboard/settings" className="ud-btn ud-btn--ghost">
            <Settings size={16} />
            Settings
          </Link>
        </div>
      </section>
    </div>
  );
}

export default DashboardPage;