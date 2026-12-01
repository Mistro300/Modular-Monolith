'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { ArrowRight, Building2, Calendar, Plus } from 'lucide-react';
import { GlobalRole, Severity } from '@vulnops/shared-types';
import { ClassificationBadge } from '@/components/ui/Badges';
import { apiFetch } from '@/lib/api-client';
import { useAuth } from '@/lib/auth-context';

interface AssessmentCardData {
  id: string;
  title: string;
  scopeSummary: string;
  methodology: string;
  classification: string;
  status: string;
  startDate: string;
  endDate: string | null;
  organization: { id: string; name: string; industry?: string | null };
  severityCounts: Record<Severity, number>;
  maxCvssScore: number;
  remediationRate: number;
  _count: { assets: number; findings: number; reportSnapshots: number };
}

function MiniStackedSeverityBar({ counts }: { counts: Record<Severity, number> }) {
  const total =
    counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW + counts.INFO;
  if (total === 0) {
    return (
      <div className="h-2.5 w-full overflow-hidden rounded-full bg-subtle">
        <div className="h-full w-full bg-subtle" />
      </div>
    );
  }

  const segments: Array<{ key: Severity; color: string; count: number }> = [
    { key: Severity.CRITICAL, color: 'bg-[#991B1B]', count: counts.CRITICAL },
    { key: Severity.HIGH, color: 'bg-[#C2410C]', count: counts.HIGH },
    { key: Severity.MEDIUM, color: 'bg-[#D97706]', count: counts.MEDIUM },
    { key: Severity.LOW, color: 'bg-[#0369A1]', count: counts.LOW },
    { key: Severity.INFO, color: 'bg-[#64748B]', count: counts.INFO },
  ];

  return (
    <div className="space-y-1.5">
      <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-subtle">
        {segments.map((s) =>
          s.count > 0 ? (
            <div
              key={s.key}
              title={`${s.key}: ${s.count}`}
              style={{ width: `${(s.count / total) * 100}%` }}
              className={`${s.color} h-full`}
            />
          ) : null,
        )}
      </div>
      <div className="flex flex-wrap gap-2 font-mono-audit text-[11px]">
        <span className="text-severity-criticalFg">C:{counts.CRITICAL}</span>
        <span className="text-severity-highFg">H:{counts.HIGH}</span>
        <span className="text-severity-mediumFg">M:{counts.MEDIUM}</span>
        <span className="text-severity-lowFg">L:{counts.LOW}</span>
        <span className="text-severity-infoFg">I:{counts.INFO}</span>
      </div>
    </div>
  );
}

export function AssessmentsDirectory() {
  const { user } = useAuth();
  const [assessments, setAssessments] = useState<AssessmentCardData[]>([]);
  const [loading, setLoading] = useState(true);
  const [showCreate, setShowCreate] = useState(false);
  const [orgs, setOrgs] = useState<Array<{ id: string; name: string }>>([]);
  const [newTitle, setNewTitle] = useState('');
  const [newOrgId, setNewOrgId] = useState('');
  const [newScope, setNewScope] = useState('');

  const canCreate = user?.role === GlobalRole.ADMIN || user?.role === GlobalRole.LEAD;

  async function loadAssessments() {
    setLoading(true);
    try {
      const list = await apiFetch<AssessmentCardData[]>('/assessments');
      setAssessments(list);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (!user) return;
    loadAssessments();
    if (canCreate) {
      apiFetch<Array<{ id: string; name: string }>>('/assessments/organizations')
        .then((list) => {
          setOrgs(list);
          if (list[0]) setNewOrgId(list[0].id);
        })
        .catch(() => {});
    }
  }, [user, canCreate]);

  async function handleCreateAssessment(e: React.FormEvent) {
    e.preventDefault();
    await apiFetch('/assessments', {
      method: 'POST',
      body: JSON.stringify({
        organizationId: newOrgId,
        title: newTitle,
        scopeSummary: newScope,
        startDate: new Date().toISOString(),
      }),
    });
    setNewTitle('');
    setNewScope('');
    setShowCreate(false);
    loadAssessments();
  }

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border pb-4">
        <div>
          <p className="font-mono-audit text-xs font-semibold uppercase tracking-wider text-brand">
            OWASP Top 10 &amp; CVSS v3.1 Portfolio
          </p>
          <h1 className="font-display text-2xl font-bold text-ink-primary">
            Assessments Directory
          </h1>
        </div>
        {canCreate && (
          <button
            type="button"
            onClick={() => setShowCreate(true)}
            className="inline-flex items-center gap-1.5 rounded-md bg-brand px-4 py-2 text-xs font-semibold text-white transition hover:bg-brand-hover"
          >
            <Plus className="h-4 w-4" /> New Assessment
          </button>
        )}
      </div>

      {loading ? (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {[1, 2].map((n) => (
            <div key={n} className="h-48 animate-pulse rounded-lg border border-border bg-surface" />
          ))}
        </div>
      ) : assessments.length === 0 ? (
        <div className="rounded-lg border border-dashed border-border bg-surface p-12 text-center text-sm text-ink-secondary">
          No assessments assigned to your account yet.
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {assessments.map((a) => (
            <div
              key={a.id}
              className="flex flex-col justify-between rounded-lg border border-border bg-surface p-5 shadow-xs transition hover:border-brand/60"
            >
              <div>
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink-secondary">
                    <Building2 className="h-3.5 w-3.5 text-brand" />
                    {a.organization.name}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <ClassificationBadge level={a.classification} />
                    <span className="rounded bg-subtle px-2 py-0.5 font-mono-audit text-[10px] font-semibold text-ink-secondary">
                      {a.status}
                    </span>
                  </div>
                </div>

                <h2 className="font-display text-base font-bold text-ink-primary">{a.title}</h2>
                <p className="mt-1 line-clamp-2 text-xs text-ink-secondary">{a.scopeSummary}</p>

                <div className="mt-4">
                  <div className="mb-1 flex items-center justify-between text-[11px] text-ink-secondary">
                    <span>Severity Distribution ({a._count.findings} findings)</span>
                    <span className="font-mono-audit">
                      Max CVSS: <strong>{a.maxCvssScore.toFixed(1)}</strong> · Remediated:{' '}
                      <strong>{a.remediationRate}%</strong>
                    </span>
                  </div>
                  <MiniStackedSeverityBar counts={a.severityCounts} />
                </div>
              </div>

              <div className="mt-5 flex items-center justify-between border-t border-border pt-3">
                <span className="inline-flex items-center gap-1 font-mono-audit text-[11px] text-ink-secondary">
                  <Calendar className="h-3.5 w-3.5" />
                  {new Date(a.startDate).toLocaleDateString()}
                </span>

                <div className="flex items-center gap-2">
                  <Link
                    href={`/assessments/${a.id}/dashboard`}
                    className="inline-flex items-center gap-1 rounded border border-border bg-canvas px-2.5 py-1 text-xs font-semibold text-ink-primary hover:border-brand"
                  >
                    Dashboard
                  </Link>
                  <Link
                    href={`/assessments/${a.id}/report`}
                    className="inline-flex items-center gap-1 rounded border border-border bg-canvas px-2.5 py-1 text-xs font-semibold text-brand hover:border-brand"
                  >
                    Report
                  </Link>
                  <Link
                    href={`/assessments/${a.id}/findings`}
                    className="inline-flex items-center gap-1 rounded bg-brand px-3 py-1 text-xs font-semibold text-white hover:bg-brand-hover"
                  >
                    Findings
                    <ArrowRight className="h-3.5 w-3.5 rtl:rotate-180" />
                  </Link>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <form
            onSubmit={handleCreateAssessment}
            className="w-full max-w-lg space-y-4 rounded-xl border border-border bg-surface p-6 shadow-xl"
          >
            <h2 className="font-display text-base font-bold text-ink-primary">
              Create New Security Assessment
            </h2>
            <div>
              <label className="mb-1 block text-xs font-semibold text-ink-secondary">
                Client Organization
              </label>
              <select
                required
                value={newOrgId}
                onChange={(e) => setNewOrgId(e.target.value)}
                className="w-full rounded-md border border-border bg-canvas px-3 py-2 text-sm text-ink-primary"
              >
                {orgs.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-semibold text-ink-secondary">
                Assessment Title
              </label>
              <input
                type="text"
                required
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="Q1 2027 Web & API OWASP Assessment"
                className="w-full rounded-md border border-border bg-canvas px-3 py-2 text-sm text-ink-primary"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-semibold text-ink-secondary">
                Scope Summary
              </label>
              <textarea
                rows={3}
                required
                value={newScope}
                onChange={(e) => setNewScope(e.target.value)}
                placeholder="Domains, APIs, IP ranges, and testing constraints..."
                className="w-full rounded-md border border-border bg-canvas p-2.5 text-sm text-ink-primary"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="rounded-md border border-border px-4 py-2 text-xs font-semibold text-ink-secondary"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="rounded-md bg-brand px-4 py-2 text-xs font-semibold text-white hover:bg-brand-hover"
              >
                Create Assessment
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
