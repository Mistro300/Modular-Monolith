'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { Plus, Search, ShieldAlert } from 'lucide-react';
import { FindingStatus, OWASP_TOP_10_2021, Severity } from '@vulnops/shared-types';
import { AuditShell } from '@/components/shell/AuditShell';
import { LifecycleBadge, SeverityBadge } from '@/components/ui/Badges';
import { apiFetch } from '@/lib/api-client';
import { useAuth } from '@/lib/auth-context';

interface FindingRow {
  id: string;
  findingCode: string;
  title: string;
  owaspCategory: string;
  cweId: string | null;
  cvssVector: string;
  finalScore: string | number;
  severity: Severity;
  status: FindingStatus;
  remediationHorizon: string;
  _count: { evidences: number; retests: number };
}

export function FindingsListRouteView() {
  const params = useParams<{ assessmentId: string }>();
  const assessmentId = params.assessmentId || 'asmt_demo_fintrust_q4';
  const { isClientViewer } = useAuth();
  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [owaspCategory, setOwaspCategory] = useState('');
  const [search, setSearch] = useState('');

  useEffect(() => {
    const qs = new URLSearchParams();
    if (severity) qs.set('severity', severity);
    if (status) qs.set('status', status);
    if (owaspCategory) qs.set('owaspCategory', owaspCategory);
    if (search.trim()) qs.set('search', search.trim());

    setLoading(true);
    apiFetch<FindingRow[]>(`/assessments/${assessmentId}/findings?${qs.toString()}`)
      .then(setFindings)
      .catch(() => setFindings([]))
      .finally(() => setLoading(false));
  }, [assessmentId, severity, status, owaspCategory, search]);

  return (
    <AuditShell activeAssessmentId={assessmentId}>
      <div className="mx-auto max-w-6xl space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
          <div>
            <p className="font-mono-audit text-xs font-semibold uppercase tracking-wider text-brand">
              Assessment Findings Register
            </p>
            <h1 className="font-display text-2xl font-bold text-ink-primary">
              Vulnerabilities &amp; PoC Evidence
            </h1>
          </div>

          {!isClientViewer && (
            <Link
              href={`/assessments/${assessmentId}/findings/new`}
              className="inline-flex items-center gap-1.5 rounded-md bg-brand px-4 py-2 text-xs font-semibold text-white transition hover:bg-brand-hover"
            >
              <Plus className="h-4 w-4" /> Add Vulnerability &amp; PoC
            </Link>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 rounded-lg border border-border bg-surface p-3 md:grid-cols-4">
          <div className="relative">
            <Search className="pointer-events-none absolute start-2.5 top-2.5 h-4 w-4 text-ink-secondary" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search title, VULN-001, CWE..."
              className="w-full rounded-md border border-border bg-canvas py-1.5 pe-3 ps-8 text-xs text-ink-primary focus:border-brand focus:outline-none"
            />
          </div>

          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="rounded-md border border-border bg-canvas px-3 py-1.5 text-xs text-ink-primary"
          >
            <option value="">All Severities</option>
            {Object.values(Severity).map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="rounded-md border border-border bg-canvas px-3 py-1.5 text-xs text-ink-primary"
          >
            <option value="">All Statuses</option>
            {Object.values(FindingStatus).map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>

          <select
            value={owaspCategory}
            onChange={(e) => setOwaspCategory(e.target.value)}
            className="rounded-md border border-border bg-canvas px-3 py-1.5 text-xs text-ink-primary"
          >
            <option value="">All OWASP Top 10</option>
            {OWASP_TOP_10_2021.map((c) => (
              <option key={c.code} value={c.code}>
                {c.code} — {c.nameEn}
              </option>
            ))}
          </select>
        </div>

        <div className="overflow-x-auto rounded-lg border border-border bg-surface">
          <table className="w-full border-collapse text-start text-xs">
            <thead>
              <tr className="border-b border-border bg-subtle/70 text-ink-secondary">
                <th className="px-4 py-3 text-start font-semibold">Code</th>
                <th className="px-4 py-3 text-start font-semibold">Vulnerability</th>
                <th className="px-4 py-3 text-start font-semibold">OWASP / CWE</th>
                <th className="px-4 py-3 text-start font-semibold">CVSS &amp; Severity</th>
                <th className="px-4 py-3 text-start font-semibold">Status</th>
                <th className="px-4 py-3 text-start font-semibold">PoC</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border">
              {loading ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-ink-secondary">
                    Loading findings...
                  </td>
                </tr>
              ) : findings.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-10 text-center text-ink-secondary">
                    <ShieldAlert className="mx-auto mb-2 h-6 w-6 text-ink-secondary" />
                    No findings match the current filters.
                  </td>
                </tr>
              ) : (
                findings.map((f) => (
                  <tr key={f.id} className="transition hover:bg-subtle/40">
                    <td className="px-4 py-3 font-mono-audit font-bold text-brand">
                      {f.findingCode}
                    </td>
                    <td className="px-4 py-3">
                      <Link
                        href={`/assessments/${assessmentId}/findings/${f.id}`}
                        className="font-semibold text-ink-primary hover:text-brand hover:underline"
                      >
                        {f.title}
                      </Link>
                    </td>
                    <td className="px-4 py-3 font-mono-audit text-ink-secondary">
                      {f.owaspCategory}
                      {f.cweId ? ` · ${f.cweId}` : ''}
                    </td>
                    <td className="px-4 py-3">
                      <SeverityBadge severity={f.severity} score={f.finalScore} />
                    </td>
                    <td className="px-4 py-3">
                      <LifecycleBadge status={f.status} />
                    </td>
                    <td className="px-4 py-3 font-mono-audit text-ink-secondary">
                      {f._count.evidences} items
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </AuditShell>
  );
}
