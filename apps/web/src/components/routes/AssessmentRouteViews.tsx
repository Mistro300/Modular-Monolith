'use client';

import { useParams } from 'next/navigation';
import { AuditShell } from '@/components/shell/AuditShell';
import { SeverityDashboard } from '@/features/dashboard/SeverityDashboard';
import { VulnerabilityForm } from '@/features/findings/VulnerabilityForm';
import { FinalReportViewer } from '@/features/reports/FinalReportViewer';
import { ScanImportWizard } from '@/features/scan-import/ScanImportWizard';

function resolvePathSegment(indexFromAssessments: number, fallback: string): string {
  if (typeof window !== 'undefined') {
    const parts = window.location.pathname.split('/').filter(Boolean);
    const idx = parts.indexOf('assessments');
    if (idx !== -1 && parts[idx + indexFromAssessments]) {
      return parts[idx + indexFromAssessments];
    }
  }
  return fallback;
}

export function DashboardRouteView() {
  const params = useParams<{ assessmentId: string }>();
  const assessmentId = resolvePathSegment(1, params.assessmentId || 'asmt_demo_fintrust_q4');
  return (
    <AuditShell activeAssessmentId={assessmentId}>
      <SeverityDashboard assessmentId={assessmentId} />
    </AuditShell>
  );
}

export function NewFindingRouteView() {
  const params = useParams<{ assessmentId: string }>();
  const assessmentId = resolvePathSegment(1, params.assessmentId || 'asmt_demo_fintrust_q4');
  return (
    <AuditShell activeAssessmentId={assessmentId}>
      <VulnerabilityForm assessmentId={assessmentId} />
    </AuditShell>
  );
}

export function EditFindingRouteView() {
  const params = useParams<{ assessmentId: string; findingId: string }>();
  const assessmentId = resolvePathSegment(1, params.assessmentId || 'asmt_demo_fintrust_q4');
  const findingId = resolvePathSegment(3, params.findingId || 'fnd_demo_001');
  return (
    <AuditShell activeAssessmentId={assessmentId}>
      <VulnerabilityForm assessmentId={assessmentId} findingId={findingId} />
    </AuditShell>
  );
}

export function ScanImportRouteView() {
  const params = useParams<{ assessmentId: string }>();
  const assessmentId = resolvePathSegment(1, params.assessmentId || 'asmt_demo_fintrust_q4');
  return (
    <AuditShell activeAssessmentId={assessmentId}>
      <ScanImportWizard assessmentId={assessmentId} />
    </AuditShell>
  );
}

export function ReportRouteView() {
  const params = useParams<{ assessmentId: string }>();
  const assessmentId = resolvePathSegment(1, params.assessmentId || 'asmt_demo_fintrust_q4');
  return (
    <AuditShell activeAssessmentId={assessmentId}>
      <FinalReportViewer assessmentId={assessmentId} />
    </AuditShell>
  );
}
