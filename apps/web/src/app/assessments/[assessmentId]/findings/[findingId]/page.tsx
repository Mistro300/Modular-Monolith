'use client';

import { useParams } from 'next/navigation';
import { AuditShell } from '@/components/shell/AuditShell';
import { VulnerabilityForm } from '@/features/findings/VulnerabilityForm';

export default function EditFindingPage() {
  const params = useParams<{ assessmentId: string; findingId: string }>();
  return (
    <AuditShell activeAssessmentId={params.assessmentId}>
      <VulnerabilityForm assessmentId={params.assessmentId} findingId={params.findingId} />
    </AuditShell>
  );
}
