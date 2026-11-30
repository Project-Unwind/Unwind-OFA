import { Settings } from 'lucide-react';
import DashboardComingSoonPage from '../../../src/views/DashboardComingSoonPage';

export default function Page() {
  return (
    <DashboardComingSoonPage
      eyebrow="ACCOUNT / SETTINGS"
      title="Account settings."
      description="Customize your Unwind OFA experience and account preferences."
      icon={Settings}
      features={[
        'Account preferences',
        'Privacy controls',
        'Session preferences',
        'Account management',
      ]}
    />
  );
}