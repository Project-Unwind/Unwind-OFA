import Link from 'next/link';
import type { LucideIcon } from 'lucide-react';
import { ArrowLeft, Clock3, ShieldCheck } from 'lucide-react';

import './DashboardComingSoonPage.css';

interface DashboardComingSoonPageProps {
  eyebrow: string;
  title: string;
  description: string;
  icon: LucideIcon;
  features: string[];
}

export default function DashboardComingSoonPage({
  eyebrow,
  title,
  description,
  icon: Icon,
  features,
}: DashboardComingSoonPageProps) {
  return (
    <div className="dashboard-coming-page">
      <header className="dashboard-coming-header">
        <span className="dashboard-eyebrow">{eyebrow}</span>
        <h1>{title}</h1>
        <p>{description}</p>
      </header>

      <section className="dashboard-coming-hero">
        <div className="dashboard-coming-icon">
          <Icon size={34} strokeWidth={1.6} />
        </div>

        <span className="dashboard-coming-badge">
          <Clock3 size={13} />
          COMING SOON
        </span>

        <h2>Something thoughtful is taking shape.</h2>

        <p>
          We're working on this part of the Unwind ecosystem.
          This workspace will become available in a future release.
        </p>

        <div className="dashboard-coming-divider" />

        <div className="dashboard-coming-features">
          <span>PLANNED FOR THIS WORKSPACE</span>

          {features.map((feature) => (
            <div key={feature} className="dashboard-coming-feature">
              <ShieldCheck size={16} />
              <span>{feature}</span>
            </div>
          ))}
        </div>

        <Link
          href="/dashboard"
          className="dashboard-coming-back"
        >
          <ArrowLeft size={16} />
          Back to overview
        </Link>
      </section>
    </div>
  );
}