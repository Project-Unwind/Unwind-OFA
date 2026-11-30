import { AppWindow } from 'lucide-react';
import DashboardComingSoonPage from '../../../src/views/DashboardComingSoonPage';

export default function Page() {
  return (
    <DashboardComingSoonPage
      eyebrow="UNWIND ECOSYSTEM / CONNECT"
      title="Unwind Connect."
      description="One identity for accessing applications across the Unwind ecosystem."
      icon={AppWindow}
      features={[
        'Connected application management',
        'Unified authentication',
        'Application access controls',
        'Unwind ecosystem integration',
      ]}
    />
  );
}