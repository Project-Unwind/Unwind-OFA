import { LockKeyhole } from 'lucide-react';
import DashboardComingSoonPage from '../../../src/views/DashboardComingSoonPage';

export default function Page() {
  return (
    <DashboardComingSoonPage
      eyebrow="UNWIND ECOSYSTEM / VAULT"
      title="Unwind Vault."
      description="Your secure space for managing passwords and digital credentials."
      icon={LockKeyhole}
      features={[
        'Zero-knowledge encrypted password storage',
        'Secure credential management',
        'Cross-device vault access',
        'Password security insights',
      ]}
    />
  );
}