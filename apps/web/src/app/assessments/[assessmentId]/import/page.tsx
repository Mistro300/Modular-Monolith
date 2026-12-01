'use client';

import { useParams } from 'next/navigation';
import { AuditShell } from '@/components/shell/AuditShell';
import { ScanImportWizard } from '@/features/scan-import/ScanImportWizard';

export default function AssessmentScanImportPage() {
  const params = useParams<{ assessmentId: string }>();
  return (
    <AuditShell activeAssessmentId={params.assessmentId}>
      <ScanImportWizard assessmentId={params.assessmentId} />
    </AuditShell>
  );
}
