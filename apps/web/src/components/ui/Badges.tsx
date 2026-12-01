'use client';

import React from 'react';
import { ClassificationLevel, FindingStatus, Severity } from '@vulnops/shared-types';
import { useTranslations } from 'next-intl';

export function SeverityBadge({
  severity,
  score,
  solid = true,
}: {
  severity: Severity | string;
  score?: number | string;
  solid?: boolean;
}) {
  const t = useTranslations('severity');
  const solidStyles: Record<string, string> = {
    CRITICAL: 'bg-[#A11D33] text-white border-transparent shadow-xs',
    HIGH: 'bg-[#EA580C] text-white border-transparent shadow-xs',
    MEDIUM: 'bg-[#D97706] text-white border-transparent shadow-xs',
    LOW: 'bg-[#0D9488] text-white border-transparent shadow-xs',
    INFO: 'bg-[#475569] text-white border-transparent shadow-xs',
  };
  const softStyles: Record<string, string> = {
    CRITICAL: 'bg-severity-criticalBg text-severity-criticalFg border-severity-criticalFg/25',
    HIGH: 'bg-severity-highBg text-severity-highFg border-severity-highFg/25',
    MEDIUM: 'bg-severity-mediumBg text-severity-mediumFg border-severity-mediumFg/25',
    LOW: 'bg-severity-lowBg text-severity-lowFg border-severity-lowFg/25',
    INFO: 'bg-severity-infoBg text-severity-infoFg border-severity-infoFg/25',
  };

  const label = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(severity)
    ? t(severity as Severity)
    : severity;

  const palette = solid ? solidStyles : softStyles;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${
        palette[severity] ?? palette.INFO
      }`}
    >
      {score !== undefined && (
        <span className="font-mono-audit font-extrabold">{Number(score).toFixed(1)}</span>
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
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-semibold ${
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
      <span className="inline-flex items-center gap-1 rounded-full bg-[#F59E0B]/20 px-2.5 py-0.5 font-mono-audit text-[11px] font-bold text-[#B45309] ring-1 ring-[#F59E0B]/40 dark:text-[#FCD34D]">
        TLP:AMBER
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded-full bg-doc-confidentialBg px-2.5 py-0.5 font-mono-audit text-[11px] font-bold text-doc-confidentialFg ring-1 ring-doc-confidentialFg/25">
      CONFIDENTIAL
    </span>
  );
}
