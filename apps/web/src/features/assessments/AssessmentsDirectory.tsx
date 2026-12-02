'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  FileBarChart2,
  FolderLock,
  LayoutDashboard,
  Plus,
  Search,
  SlidersHorizontal,
} from 'lucide-react';
import { GlobalRole, Severity } from '@vulnops/shared-types';
import { ClassificationBadge } from '@/components/ui/Badges';
import { apiFetch } from '@/lib/api-client';
import { useAuth } from '@/lib/auth-context';
import { useAppLocale } from '@/lib/intl-provider';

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

function MiniStackedSeverityBar({
  counts,
  isAr,
}: {
  counts: Record<Severity, number>;
  isAr: boolean;
}) {
  const total =
    counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW + counts.INFO;
  if (total === 0) {
    return <div className="h-2.5 w-full rounded-full bg-subtle" />;
  }

  const segments: Array<{ key: Severity; color: string; count: number }> = [
    { key: Severity.CRITICAL, color: 'bg-[#DC2626]', count: counts.CRITICAL },
    { key: Severity.HIGH, color: 'bg-[#F97316]', count: counts.HIGH },
    { key: Severity.MEDIUM, color: 'bg-[#FACC15]', count: counts.MEDIUM },
    { key: Severity.LOW, color: 'bg-[#22C55E]', count: counts.LOW },
    { key: Severity.INFO, color: 'bg-[#3B82F6]', count: counts.INFO },
  ];

  return (
    <div className="space-y-2">
      <div className="flex h-2.5 w-full gap-0.5 overflow-hidden rounded-full bg-subtle">
        {segments.map((s) =>
          s.count > 0 ? (
            <div
              key={s.key}
              title={`${s.key}: ${s.count}`}
              style={{ width: `${(s.count / total) * 100}%` }}
              className={`${s.color} h-full first:rounded-s-full last:rounded-e-full`}
            />
          ) : null,
        )}
      </div>
      <div className="text-xs font-medium text-ink-secondary">
        {isAr ? (
          <>
            {total} ثغرات: حرج: <strong>{counts.CRITICAL}</strong>، عالٍ:{' '}
            <strong>{counts.HIGH}</strong>، متوسط: <strong>{counts.MEDIUM}</strong>، منخفض:{' '}
            <strong>{counts.LOW}</strong>، معلوماتي: <strong>{counts.INFO}</strong>
          </>
        ) : (
          <>
            {total} Findings: Critical: <strong>{counts.CRITICAL}</strong>, High:{' '}
            <strong>{counts.HIGH}</strong>, Medium: <strong>{counts.MEDIUM}</strong>, Low:{' '}
            <strong>{counts.LOW}</strong>, Info: <strong>{counts.INFO}</strong>
          </>
        )}
      </div>
    </div>
  );
}

export function AssessmentsDirectory() {
  const { user } = useAuth();
  const { locale } = useAppLocale();
  const isAr = locale === 'ar';

  const [assessments, setAssessments] = useState<AssessmentCardData[]>([]);
  const [scopedAssets, setScopedAssets] = useState<string[]>([
    'portal.fintrust.example',
    'api.fintrust.example',
    '203.0.113.42',
  ]);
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
      if (list[0]) {
        apiFetch<Array<{ identifier: string }>>(`/assessments/${list[0].id}/assets`)
          .then((al) => {
            if (al.length > 0) {
              setScopedAssets(al.map((x) => x.identifier.replace(/^https?:\/\//, '')));
            }
          })
          .catch(() => {});
      }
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
      {/* Header matching Image 3 */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="font-mono-audit text-[11px] font-bold uppercase tracking-widest text-ink-secondary">
            OWASP TOP 10 &amp; CVSS V3.1 PORTFOLIO
          </p>
          <h1 className="mt-1 font-display text-2xl font-extrabold text-ink-primary sm:text-3xl">
            {isAr ? 'دليل المشاريع · Assessments Directory' : 'Assessments Directory'}
          </h1>
        </div>
        {canCreate && (
          <button
            type="button"
            onClick={() => setShowCreate(true)}
            className="inline-flex items-center gap-2 rounded-xl bg-[#0B182E] px-4 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-[#14284A] dark:bg-cyan-500 dark:text-slate-950"
          >
            <Plus className="h-4 w-4 text-cyan-300 dark:text-slate-950" />
            {isAr ? 'تقييم جديد' : 'New Assessment'}
          </button>
        )}
      </div>

      {loading ? (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          <div className="h-72 animate-pulse rounded-2xl border border-border bg-surface lg:col-span-2" />
          <div className="h-72 animate-pulse rounded-2xl border border-dashed border-border bg-surface" />
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-3">
          {assessments.map((a) => (
            <div
              key={a.id}
              className="flex flex-col justify-between rounded-2xl border border-border bg-surface p-6 shadow-card transition hover:border-brand-accent/50 lg:col-span-2"
            >
              <div>
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="flex-1 space-y-2.5">
                    <h2 className="font-display text-lg font-extrabold leading-snug text-ink-primary">
                      {a.title}
                    </h2>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-full bg-[#13355B] px-3 py-1 font-display text-[11px] font-bold text-white">
                        {a.organization.name}
                      </span>
                      <ClassificationBadge level={a.classification} />
                      <span className="rounded-full bg-amber-100 px-3 py-0.5 text-[11px] font-semibold text-amber-900 dark:bg-amber-900/30 dark:text-amber-200">
                        {isAr ? `قيد المراجعة \\ ${a.status}` : a.status.replace(/_/g, ' ')}
                      </span>
                    </div>
                  </div>

                  {/* 3D-style Locked Folder Icon Tile */}
                  <div className="flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl bg-gradient-to-br from-[#1B3A5C] via-[#13536B] to-[#0D9488] text-cyan-200 shadow-lg">
                    <FolderLock className="h-8 w-8" />
                  </div>
                </div>

                {/* Scoped Assets Chips */}
                <div className="mt-5 space-y-2">
                  <div className="font-display text-xs font-bold text-ink-secondary">
                    {isAr ? 'الأصول ضمن النطاق · Scoped Assets' : 'Scoped Assets'}
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {scopedAssets.slice(0, 4).map((asset) => (
                      <span
                        key={asset}
                        className="rounded-full border border-border bg-subtle/70 px-3 py-1 font-mono-audit text-[11px] font-semibold text-ink-primary"
                      >
                        {asset}
                      </span>
                    ))}
                  </div>
                </div>

                {/* CVSS Max & Remediation Pill Strip */}
                <div className="mt-4 flex items-center gap-2 rounded-xl border border-border bg-subtle/60 px-3.5 py-2 text-xs font-semibold text-ink-primary">
                  <SlidersHorizontal className="h-3.5 w-3.5 text-brand-accent" />
                  <span>
                    {isAr ? (
                      <>
                        الحد الأقصى لـ{' '}
                        <span className="font-mono-audit">CVSS: {a.maxCvssScore.toFixed(1)}</span> ·
                        المعالجة: <span className="font-mono-audit">{a.remediationRate}%</span>
                      </>
                    ) : (
                      <>
                        Max <span className="font-mono-audit">CVSS: {a.maxCvssScore.toFixed(1)}</span>{' '}
                        · Remediation: <span className="font-mono-audit">{a.remediationRate}%</span>
                      </>
                    )}
                  </span>
                </div>

                {/* 5-Segment Mini Stacked Severity Bar */}
                <div className="mt-4">
                  <MiniStackedSeverityBar counts={a.severityCounts} isAr={isAr} />
                </div>
              </div>

              {/* Footer: Date + 3 Clean Icon Action Buttons */}
              <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-border pt-4">
                <div className="text-xs text-ink-secondary">
                  <div className="font-bold text-ink-primary">
                    {new Date(a.startDate).toLocaleDateString(isAr ? 'ar-EG' : 'en-US', {
                      day: 'numeric',
                      month: 'long',
                      year: 'numeric',
                    })}
                  </div>
                  <div className="font-mono-audit text-[11px]">
                    {a.startDate.slice(0, 10).replace(/-/g, '/')}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <Link
                    href={`/assessments/${a.id}/dashboard`}
                    className="flex flex-col items-center gap-1 rounded-xl border border-border bg-subtle/60 px-3.5 py-2 text-[11px] font-bold text-ink-primary transition hover:border-brand-accent hover:bg-brand-soft"
                  >
                    <LayoutDashboard className="h-4 w-4 text-brand dark:text-cyan-300" />
                    <span>{isAr ? 'لوحة التحكم' : 'Dashboard'}</span>
                  </Link>
                  <Link
                    href={`/assessments/${a.id}/findings`}
                    className="flex flex-col items-center gap-1 rounded-xl border border-border bg-subtle/60 px-3.5 py-2 text-[11px] font-bold text-ink-primary transition hover:border-brand-accent hover:bg-brand-soft"
                  >
                    <Search className="h-4 w-4 text-brand dark:text-cyan-300" />
                    <span>{isAr ? 'الثغرات' : 'Findings'}</span>
                  </Link>
                  <Link
                    href={`/assessments/${a.id}/report`}
                    className="flex flex-col items-center gap-1 rounded-xl border border-border bg-subtle/60 px-3.5 py-2 text-[11px] font-bold text-ink-primary transition hover:border-brand-accent hover:bg-brand-soft"
                  >
                    <FileBarChart2 className="h-4 w-4 text-brand dark:text-cyan-300" />
                    <span>{isAr ? 'التقرير' : 'Report'}</span>
                  </Link>
                </div>
              </div>
            </div>
          ))}

          {/* Dashed Quick-Create Card */}
          {canCreate && (
            <button
              type="button"
              onClick={() => setShowCreate(true)}
              className="flex min-h-[280px] flex-col items-center justify-center gap-3 rounded-2xl border-2 border-dashed border-border bg-surface/60 p-6 text-center transition hover:border-brand-accent hover:bg-brand-soft/40"
            >
              <span className="flex h-12 w-12 items-center justify-center rounded-2xl bg-subtle text-ink-secondary">
                <Plus className="h-6 w-6" />
              </span>
              <span className="font-display text-sm font-bold text-ink-primary">
                {isAr ? 'إضافة تقييم أمني جديد' : 'Add New Security Assessment'}
              </span>
            </button>
          )}
        </div>
      )}

      {showCreate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/55 p-4 backdrop-blur-xs">
          <form
            onSubmit={handleCreateAssessment}
            className="w-full max-w-lg space-y-4 rounded-2xl border border-border bg-surface p-6 shadow-2xl"
          >
            <h2 className="font-display text-base font-extrabold text-ink-primary">
              {isAr ? 'إنشاء تقييم أمني جديد' : 'Create New Security Assessment'}
            </h2>
            <div>
              <label className="mb-1 block text-xs font-bold text-ink-secondary">
                {isAr ? 'الجهة / العميل' : 'Organization / Client'}
              </label>
              <select
                required
                value={newOrgId}
                onChange={(e) => setNewOrgId(e.target.value)}
                className="w-full rounded-xl border border-border bg-canvas px-3 py-2 text-sm text-ink-primary"
              >
                {orgs.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="mb-1 block text-xs font-bold text-ink-secondary">
                {isAr ? 'عنوان المشروع' : 'Assessment Title'}
              </label>
              <input
                type="text"
                required
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder={
                  isAr
                    ? 'تقييم أمن تطبيق الويب والـ API — Q1 2027'
                    : 'Web Application & Open Banking API Assessment — Q1 2027'
                }
                className="w-full rounded-xl border border-border bg-canvas px-3 py-2 text-sm text-ink-primary"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-bold text-ink-secondary">
                {isAr ? 'نطاق الفحص (Scope Summary)' : 'Scope Summary'}
              </label>
              <textarea
                rows={3}
                required
                value={newScope}
                onChange={(e) => setNewScope(e.target.value)}
                placeholder={
                  isAr
                    ? 'النطاقات، الـ APIs، عناوين IP المستهدفة...'
                    : 'Target domains, API endpoints, and IP ranges...'
                }
                className="w-full rounded-xl border border-border bg-canvas p-2.5 text-sm text-ink-primary"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="rounded-xl border border-border px-4 py-2 text-xs font-bold text-ink-secondary"
              >
                {isAr ? 'إلغاء' : 'Cancel'}
              </button>
              <button
                type="submit"
                className="rounded-xl bg-[#0B182E] px-4 py-2 text-xs font-bold text-white hover:bg-[#14284A]"
              >
                {isAr ? 'حفظ وإنشاء' : 'Save & Create'}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
