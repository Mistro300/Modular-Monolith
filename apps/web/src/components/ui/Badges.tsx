'use client';

import React from 'react';
import { ClassificationLevel, FindingStatus, Severity } from '@vulnops/shared-types';
import { useTranslations } from 'next-intl';

export function SeverityBadge({
  severity,
  score,
  solidCritical = true,
}: {
  severity: Severity | string;
  score?: number | string;
  solidCritical?: boolean;
}) {
  const t = useTranslations('severity');
  const styles: Record<string, string> = {
    CRITICAL: solidCritical
      ? 'bg-severity-criticalSolidBg text-severity-criticalSolidFg border-transparent'
      : 'bg-severity-criticalBg text-severity-criticalFg border-severity-criticalFg/25',
    HIGH: 'bg-severity-highBg text-severity-highFg border-severity-highFg/25',
    MEDIUM: 'bg-severity-mediumBg text-severity-mediumFg border-severity-mediumFg/25',
    LOW: 'bg-severity-lowBg text-severity-lowFg border-severity-lowFg/25',
    INFO: 'bg-severity-infoBg text-severity-infoFg border-severity-infoFg/25',
  };

  const label = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(severity)
    ? t(severity as Severity)
    : severity;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-0.5 text-xs font-semibold ${
        styles[severity] ?? styles.INFO
      }`}
    >
      {score !== undefined && (
        <span className="font-mono-audit font-bold">{Number(score).toFixed(1)}</span>
      )}
      <span>{label}</span>
    </span>
  );
}

export function LifecycleBadge({ status }: { status: FindingStatus | string }) {
  const t = useTranslations('status');
  const styles: Record<string, string> = {
    DRAFT:
      'bg-lifecycle-draftBg text-lifecycle-draftFg border border-dashed border-lifecycle-draftBorder',
    CONFIRMED: 'bg-lifecycle-confirmedBg text-lifecycle-confirmedFg border border-transparent',
    IN_REMEDIATION:
      'bg-lifecycle-remediationBg text-lifecycle-remediationFg border border-transparent',
    RETEST_REQUESTED: 'bg-lifecycle-retestBg text-lifecycle-retestFg border border-transparent',
    RESOLVED: 'bg-lifecycle-resolvedBg text-lifecycle-resolvedFg border border-transparent',
    ACCEPTED_RISK: 'bg-lifecycle-acceptedBg text-lifecycle-acceptedFg border border-transparent',
  };

  const label = [
    'DRAFT',
    'CONFIRMED',
    'IN_REMEDIATION',
    'RETEST_REQUESTED',
    'RESOLVED',
    'ACCEPTED_RISK',
  ].includes(status)
    ? t(status as FindingStatus)
    : status;

  return (
    <span
      className={`inline-flex items-center rounded px-2 py-0.5 text-xs font-medium ${
        styles[status] ?? styles.DRAFT
      }`}
    >
      {label}
    </span>
  );
}

export function ClassificationBadge({ level }: { level: ClassificationLevel | string }) {
  if (level === 'TLP_AMBER') {
    return (
      <span className="inline-flex items-center rounded bg-doc-tlpAmberBg px-2.5 py-0.5 font-mono-audit text-xs font-bold text-doc-tlpAmberFg">
        TLP:AMBER
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded bg-doc-confidentialBg px-2.5 py-0.5 font-mono-audit text-xs font-bold text-doc-confidentialFg">
      CONFIDENTIAL
    </span>
  );
}
