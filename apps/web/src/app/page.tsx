'use client';

import { AuditShell } from '@/components/shell/AuditShell';
import { AssessmentsDirectory } from '@/features/assessments/AssessmentsDirectory';

export default function HomePage() {
  return (
    <AuditShell>
      <AssessmentsDirectory />
    </AuditShell>
  );
}
