'use client';

import { useRef, useState } from 'react';
import type { CSSProperties, KeyboardEvent, ReactNode } from 'react';
import dynamic from 'next/dynamic';
import Link from 'next/link';
import {
  Blocks,
  Check,
  Fingerprint,
  KeyRound,
  LockKeyhole,
  Plus,
  ShieldCheck,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';

import type { ModelStageProps } from '../components/ModelStage';
import './HomePage.css';

/* ------------------------------------------------------------------ */
/*  3D models  (files live in /public/models)                          */
/* ------------------------------------------------------------------ */

const SHIELD_MODEL = '/models/cyber_shield.glb';
const PROTECTOR_MODEL = '/models/protector.glb';

// The 3D canvases need an opaque background. These MUST match --deep and --wine in HomePage.css.
const SHIELD_BG = '#041c24';
const GUARD_BG = '#230b1f';

// three.js only runs in the browser, so load it client-side.
const ModelStage = dynamic(() => import('../components/ModelStage'), {
  ssr: false,
  loading: () => null,
});

function ModelFrame({
  fallback,
  ...stageProps
}: Omit<ModelStageProps, 'onReady' | 'onError'> & { fallback: ReactNode }) {
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<string | null>(null);

  return (
    <div className="ofa-frame" data-ready={ready}>
      <div className="ofa-frame-fallback" aria-hidden="true">
        {fallback}
        {error && process.env.NODE_ENV !== 'production' ? (
          <p className="ofa-frame-error">
            Could not load {stageProps.src}: {error}
          </p>
        ) : null}
      </div>
      <ModelStage {...stageProps} onReady={() => setReady(true)} onError={setError} />
    </div>
  );
}

/* ------------------------------------------------------------------ */
/*  Content                                                            */
/* ------------------------------------------------------------------ */

interface Layer {
  id: string;
  icon: LucideIcon;
  tone: 'aqua' | 'gold' | 'coral';
  tag: string;
  title: string;
  description: string;
  facts: [label: string, value: string][];
  cipher?: string;
}

const layers: Layer[] = [
  {
    id: 'identity',
    icon: Fingerprint,
    tone: 'aqua',
    tag: 'Identity and SSO',
    title: 'Unwind Identity',
    description:
      'One identity for your Unwind ecosystem. Sign in once and move seamlessly between applications.',
    facts: [
      ['Accounts you need', 'One'],
      ['Sign-ins between apps', 'None after the first'],
      ['Where it works', 'Every Unwind app'],
    ],
  },
  {
    id: 'vault',
    icon: KeyRound,
    tone: 'gold',
    tag: 'Zero-knowledge vault',
    title: 'Unwind Vault',
    description:
      'Your credentials protected through client-side encryption and keys that remain under your control.',
    facts: [
      ['Encrypted', 'On your device, before storage'],
      ['Keys held by', 'You'],
      ['What gets stored', 'Ciphertext'],
    ],
    cipher: 'a91f 03c7 e5b2 6d48 b0e1 7a3c 94d2 18fe c6a5 2b07',
  },
  {
    id: 'connect',
    icon: Blocks,
    tone: 'coral',
    tag: 'Developer platform',
    title: 'Unwind Connect',
    description:
      'A unified authentication layer designed to connect Unwind applications securely.',
    facts: [
      ['Auth layers to maintain', 'One shared layer'],
      ['Between apps', 'A secure connection'],
      ['For builders', 'Simpler integration'],
    ],
  },
];

const rail = [
  { icon: Fingerprint, title: 'Identity', text: 'One sign-in for every Unwind app' },
  { icon: KeyRound, title: 'Vault', text: 'Encrypted on your device' },
  { icon: Blocks, title: 'Connect', text: 'One secure layer between apps' },
];

const threats = [
  {
    risk: 'The same password in many places',
    answer: 'One Unwind identity replaces a separate login for every app.',
  },
  {
    risk: 'A server that holds your secrets',
    answer:
      'The vault encrypts on your device first, so what is stored is unreadable without your keys.',
  },
  {
    risk: 'Signing in again and again',
    answer: 'Sign in once, and every connected Unwind app knows it is you.',
  },
  {
    risk: 'Every app handling sign-in its own way',
    answer: 'Unwind Connect gives apps one secure, shared way to check who you are.',
  },
];

const securityPoints = [
  {
    title: 'Client-side vault encryption',
    text: 'Sensitive information is encrypted on your device before it is stored.',
  },
  {
    title: 'Privacy-first identity architecture',
    text: 'Your identity is designed around your privacy, from the ground up.',
  },
  {
    title: 'Secure connections across Unwind apps',
    text: 'One protected link between every application in the ecosystem.',
  },
];

const steps = [
  {
    title: 'Create your identity',
    description: 'Sign up once. This becomes your single account across Unwind.',
    note: 'One account for every app',
  },
  {
    title: 'Lock your vault',
    description: 'Your vault is encrypted on your device before anything is stored.',
    note: 'Encrypted on your device',
  },
  {
    title: 'Sign in anywhere',
    description: 'Move between Unwind apps without signing in again.',
    note: 'No repeat sign-ins',
  },
];

const faqs = [
  {
    q: 'What is Unwind OFA?',
    a: 'It is the shared identity and security layer for the Unwind apps: one account to sign in with, an encrypted vault for sensitive information, and a secure way for apps to connect to each other.',
  },
  {
    q: 'Do I need a separate account for each Unwind app?',
    a: 'No. Your Unwind identity is meant to be the single account across the whole ecosystem.',
  },
  {
    q: 'Who can read what is in my vault?',
    a: 'The vault is designed so information is encrypted on your device before it is stored, with keys that stay under your control.',
  },
  {
    q: 'Is it ready to use?',
    a: 'Unwind OFA is still being designed. Creating an account is the best way to follow along as it grows.',
  },
];

// An illustrative sketch only. Each entry is [kind, text]: c = comment, k = keyword, t = text.
type Token = ['c' | 'k' | 't', string];
const codeLines: Token[][] = [
  [['c', '// A sketch of the experience we are aiming for.']],
  [['c', '// The real Connect API is still being designed.']],
  [],
  [
    ['k', 'const'],
    ['t', ' session = '],
    ['k', 'await'],
    ['t', ' unwind.signIn();'],
  ],
  [],
  [['c', '// Same identity as every other Unwind app.']],
  [
    ['k', 'if'],
    ['t', ' (session.signedIn) {'],
  ],
  [
    ['t', '  '],
    ['k', 'return'],
    ['t', ' openApp(session.user);'],
  ],
  [['t', '}']],
];

const delay = (ms: number) => ({ '--d': `${ms}ms` }) as CSSProperties;

/* ------------------------------------------------------------------ */
/*  Page                                                               */
/* ------------------------------------------------------------------ */

function HomePage() {
  const [active, setActive] = useState(0);
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const current = layers[active];

  const onTabKey = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const forward = event.key === 'ArrowDown' || event.key === 'ArrowRight';
    const backward = event.key === 'ArrowUp' || event.key === 'ArrowLeft';
    if (!forward && !backward) return;

    event.preventDefault();
    const next = (index + (forward ? 1 : -1) + layers.length) % layers.length;
    setActive(next);
    tabRefs.current[next]?.focus();
  };

  return (
    <div className="ofa-home">
      {/* ============================ HERO ============================ */}
      <section className="ofa-hero ofa-dark">
        <div className="ofa-wrap ofa-hero-inner">
          <div className="ofa-hero-copy">
            <h1 className="ofa-rise" style={delay(0)}>
              One shield
              <br />
              over every
              <br />
              Unwind app.
            </h1>

            <p className="ofa-hero-lede ofa-rise" style={delay(120)}>
              Unwind OFA is the shared sign-in and encrypted vault for the Unwind apps. Make one
              account, keep your secrets on your device, and move between apps without signing in
              again.
            </p>

            <div className="ofa-actions ofa-rise" style={delay(220)}>
              <Link href="/signup" className="ofa-btn ofa-btn-primary">
                Create your account
              </Link>
              <a href="#how" className="ofa-btn ofa-btn-line">
                See how it works
              </a>
            </div>

            <div className="ofa-assurance ofa-rise" style={delay(300)}>
              <span>
                <Check size={16} /> Privacy-first architecture
              </span>
              <span>
                <Check size={16} /> Built for the Unwind ecosystem
              </span>
            </div>
          </div>

          <div className="ofa-hero-stage">
            <div className="ofa-hero-canvas">
              <ModelFrame
                src={SHIELD_MODEL}
                variant="shield"
                background={SHIELD_BG}
                alt="A glowing 3D security shield with a padlock, floating above a lit platform"
                fallback={
                  <div className="ofa-fallback ofa-fallback-aqua">
                    <ShieldCheck size={72} strokeWidth={1.1} />
                  </div>
                }
              />
            </div>

            <span className="ofa-callout ofa-callout-a" aria-hidden="true">
              <Fingerprint size={17} /> Sign in once
            </span>
            <span className="ofa-callout ofa-callout-b" aria-hidden="true">
              <LockKeyhole size={17} /> Encrypted on your device
            </span>
          </div>
        </div>

        <div className="ofa-wrap">
          <nav className="ofa-rail" aria-label="Platform overview">
            {rail.map((item, index) => {
              const Icon = item.icon;
              return (
                <a
                  href="#platform"
                  className="ofa-rail-item"
                  key={item.title}
                  onClick={() => setActive(index)}
                >
                  <Icon size={22} strokeWidth={1.6} />
                  <span>
                    <strong>{item.title}</strong>
                    {item.text}
                  </span>
                </a>
              );
            })}
          </nav>
        </div>
      </section>

      {/* ========================= WHAT IT STOPS ====================== */}
      <section className="ofa-section ofa-light ofa-ledger">
        <div className="ofa-wrap ofa-ledger-grid">
          <div className="ofa-ledger-head">
            <h2 className="ofa-h2">What the shield stands between you and</h2>
            <p className="ofa-lead">
              Four everyday ways accounts end up exposed, and what Unwind OFA does about each one.
            </p>
          </div>

          <div className="ofa-ledger-table">
            <div className="ofa-ledger-cols" aria-hidden="true">
              <span>The risk</span>
              <span>What the shield does</span>
            </div>
            <dl className="ofa-rows">
              {threats.map((item) => (
                <div className="ofa-row" key={item.risk}>
                  <dt>{item.risk}</dt>
                  <dd>{item.answer}</dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      </section>

      {/* ========================= PLATFORM =========================== */}
      <section className="ofa-section ofa-dark ofa-platform" id="platform">
        <div className="ofa-wrap">
          <h2 className="ofa-h2 ofa-h2-wide">
            One foundation, three layers you can switch between.
          </h2>
          <p className="ofa-lead">
            A unified foundation for how you authenticate, protect your credentials, and connect
            your applications. Pick a layer to see what it does.
          </p>

          <div className="ofa-platform-grid">
            <div
              className="ofa-tabs"
              role="tablist"
              aria-label="Unwind layers"
              aria-orientation="vertical"
            >
              {layers.map((layer, index) => {
                const Icon = layer.icon;
                const selected = active === index;
                return (
                  <button
                    key={layer.id}
                    ref={(el) => {
                      tabRefs.current[index] = el;
                    }}
                    type="button"
                    role="tab"
                    id={`tab-${layer.id}`}
                    aria-selected={selected}
                    aria-controls={`panel-${layer.id}`}
                    tabIndex={selected ? 0 : -1}
                    className="ofa-tab"
                    data-tone={layer.tone}
                    onClick={() => setActive(index)}
                    onKeyDown={(event) => onTabKey(event, index)}
                  >
                    <span className="ofa-tab-icon">
                      <Icon size={22} strokeWidth={1.6} />
                    </span>
                    <span className="ofa-tab-text">
                      <strong>{layer.title}</strong>
                      <span>{layer.tag}</span>
                    </span>
                  </button>
                );
              })}
            </div>

            <div
              className="ofa-tabpanel"
              role="tabpanel"
              id={`panel-${current.id}`}
              aria-labelledby={`tab-${current.id}`}
              data-tone={current.tone}
              key={current.id}
            >
              <span className="ofa-panel-tag">{current.tag}</span>
              <h3>{current.title}</h3>
              <p>{current.description}</p>

              <dl className="ofa-readout">
                {current.facts.map(([label, value]) => (
                  <div key={label}>
                    <dt>{label}</dt>
                    <dd>{value}</dd>
                  </div>
                ))}
              </dl>

              {current.cipher ? (
                <p className="ofa-cipher" aria-hidden="true">
                  {current.cipher}
                </p>
              ) : null}

              <Link href="/signup" className="ofa-panel-link">
                Get started with {current.title}
              </Link>
            </div>
          </div>
        </div>
      </section>

      {/* ===================== SECURITY (PROTECTOR) =================== */}
      <section className="ofa-section ofa-dark ofa-guard">
        <div className="ofa-wrap ofa-guard-grid">
          <div className="ofa-guard-stage">
            <div className="ofa-guard-canvas">
              <ModelFrame
                src={PROTECTOR_MODEL}
                variant="protector"
                background={GUARD_BG}
                lazy
                alt="A 3D protector guarded by two golden orbs circling it"
                fallback={
                  <div className="ofa-fallback ofa-fallback-gold">
                    <LockKeyhole size={60} strokeWidth={1.1} />
                  </div>
                }
              />
            </div>

            <span className="ofa-callout ofa-callout-gold ofa-guard-a" aria-hidden="true">
              One orb checks it is you
            </span>
            <span className="ofa-callout ofa-callout-gold ofa-guard-b" aria-hidden="true">
              One orb seals what you store
            </span>
          </div>

          <div className="ofa-guard-copy">
            <h2 className="ofa-h2">Two guards circle everything you keep.</h2>
            <p className="ofa-lead">
              Unwind OFA is being designed around privacy, strong authentication, and a vault
              architecture where sensitive information is encrypted on your device.
            </p>

            <ul className="ofa-points">
              {securityPoints.map((point) => (
                <li key={point.title}>
                  <span className="ofa-tick">
                    <Check size={15} strokeWidth={2.4} />
                  </span>
                  <div>
                    <strong>{point.title}</strong>
                    {point.text}
                  </div>
                </li>
              ))}
            </ul>

            <Link href="/security" className="ofa-link-gold">
              Read how we protect you
            </Link>
          </div>
        </div>
      </section>

      {/* ========================= HOW IT WORKS ======================= */}
      <section className="ofa-section ofa-aqua ofa-how" id="how">
        <div className="ofa-wrap">
          <h2 className="ofa-h2">Three steps to one secure account.</h2>

          <ol className="ofa-steps">
            {steps.map((step, index) => (
              <li className="ofa-step" key={step.title}>
                <span className="ofa-step-number" aria-hidden="true">
                  {index + 1}
                </span>
                <div className="ofa-step-body">
                  <h3>{step.title}</h3>
                  <p>{step.description}</p>
                </div>
                <span className="ofa-step-note">{step.note}</span>
              </li>
            ))}
          </ol>
        </div>
      </section>

      {/* ========================== CONNECT =========================== */}
      <section className="ofa-section ofa-dark ofa-connect">
        <div className="ofa-wrap">
          <div className="ofa-connect-card">
            <div className="ofa-connect-copy">
              <h2 className="ofa-h2">Building an app? Plug into the same shield.</h2>
              <p className="ofa-lead">
                Unwind Connect is designed to make secure authentication simpler across the
                applications we build, so no app has to invent its own sign-in.
              </p>

              <ul className="ofa-checks">
                <li>
                  <Check size={16} strokeWidth={2.4} /> The same identity in every Unwind app
                </li>
                <li>
                  <Check size={16} strokeWidth={2.4} /> No separate sign-in system to build
                </li>
              </ul>

              <Link href="/connect" className="ofa-btn ofa-btn-primary">
                Explore Unwind Connect
              </Link>
            </div>

            <figure className="ofa-code-figure">
              <figcaption>Illustrative sketch, not final code</figcaption>
              <pre className="ofa-code">
                <code>
                  {codeLines.map((line, lineIndex) => (
                    <span className="ofa-code-line" key={lineIndex}>
                      {line.length === 0
                        ? ' '
                        : line.map(([kind, text], tokenIndex) => (
                            <span className={`ofa-tok-${kind}`} key={tokenIndex}>
                              {text}
                            </span>
                          ))}
                    </span>
                  ))}
                </code>
              </pre>
            </figure>
          </div>
        </div>
      </section>

      {/* ============================ FAQ ============================= */}
      <section className="ofa-section ofa-light ofa-faq">
        <div className="ofa-wrap ofa-faq-grid">
          <div>
            <h2 className="ofa-h2">Questions, answered plainly.</h2>
          </div>

          <div className="ofa-faq-list">
            {faqs.map((item) => (
              <details key={item.q}>
                <summary>
                  {item.q}
                  <Plus size={22} strokeWidth={1.8} aria-hidden="true" />
                </summary>
                <p>{item.a}</p>
              </details>
            ))}
          </div>
        </div>
      </section>

      {/* ========================== CLOSING =========================== */}
      <section className="ofa-section ofa-dark ofa-closing">
        <svg className="ofa-closing-shield" viewBox="0 0 100 108" aria-hidden="true">
          <path d="M50 4 L90 18 V50 C90 76 72 95 50 102 C28 95 10 76 10 50 V18 Z" />
          <path d="M33 53 L45 65 L68 40" />
        </svg>

        <div className="ofa-wrap ofa-closing-grid">
          <h2>
            Sign in once.
            <br />
            Stay shielded.
          </h2>
          <div className="ofa-closing-side">
            <p>A connected digital experience starts with a secure foundation.</p>
            <div className="ofa-actions">
              <Link href="/signup" className="ofa-btn ofa-btn-primary ofa-btn-lg">
                Create your account
              </Link>
              <Link href="/security" className="ofa-btn ofa-btn-line ofa-btn-lg">
                Discover our security
              </Link>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}

export default HomePage;