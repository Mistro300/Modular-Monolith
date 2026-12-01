'use client';

import { AuditShell } from '@/components/shell/AuditShell';
import { AssessmentsDirectory } from '@/features/assessments/AssessmentsDirectory';

export default function AssessmentsPage() {
  return (
    <AuditShell>
      <AssessmentsDirectory />
    </AuditShell>
  );
}
