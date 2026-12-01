'use client';

import { useParams } from 'next/navigation';
import { AuditShell } from '@/components/shell/AuditShell';
import { FinalReportViewer } from '@/features/reports/FinalReportViewer';

export default function AssessmentReportPage() {
  const params = useParams<{ assessmentId: string }>();
  return (
    <AuditShell activeAssessmentId={params.assessmentId}>
      <FinalReportViewer assessmentId={params.assessmentId} />
    </AuditShell>
  );
}
