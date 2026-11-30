import type { ReactNode } from 'react';

import ProtectedRoute from '../../src/components/ProtectedRoute';
import DashboardSidebar from '../../src/components/DashboardSidebar';

export default function DashboardLayout({
  children,
}: {
  children: ReactNode;
}) {
  return (
    <ProtectedRoute>
      <div className="dashboard-shell">
        <DashboardSidebar />

        <main className="dashboard-content">
          {children}
        </main>
      </div>
    </ProtectedRoute>
  );
}