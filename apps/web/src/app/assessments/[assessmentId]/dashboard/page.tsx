'use client';

import { useParams } from 'next/navigation';
import { AuditShell } from '@/components/shell/AuditShell';
import { SeverityDashboard } from '@/features/dashboard/SeverityDashboard';

export default function AssessmentDashboardPage() {
  const params = useParams<{ assessmentId: string }>();
  return (
    <AuditShell activeAssessmentId={params.assessmentId}>
      <SeverityDashboard assessmentId={params.assessmentId} />
    </AuditShell>
  );
}
