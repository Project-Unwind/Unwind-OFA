import { UserRound } from 'lucide-react';
import DashboardComingSoonPage from '../../../src/views/DashboardComingSoonPage';

export default function Page() {
  return (
    <DashboardComingSoonPage
      eyebrow="ACCOUNT / PROFILE"
      title="Your profile."
      description="Manage the identity information associated with your Unwind OFA account."
      icon={UserRound}
      features={[
        'Account information',
        'Identity details',
        'Email verification status',
        'Profile management',
      ]}
    />
  );
}