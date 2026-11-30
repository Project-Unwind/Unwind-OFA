import { ShieldCheck } from 'lucide-react';
import DashboardComingSoonPage from '../../../src/views/DashboardComingSoonPage';

export default function Page() {
  return (
    <DashboardComingSoonPage
      eyebrow="UNWIND OFA / SECURITY"
      title="Security Center."
      description="A central place to understand and manage your account security."
      icon={ShieldCheck}
      features={[
        'Account security overview',
        'Active session management',
        'Security activity history',
        'Account protection controls',
      ]}
    />
  );
}