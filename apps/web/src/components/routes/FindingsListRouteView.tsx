'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { Check, Copy, ExternalLink, Plus, Search, ShieldAlert, X } from 'lucide-react';
import { FindingStatus, OWASP_TOP_10_2021, Severity } from '@vulnops/shared-types';
import { AuditShell } from '@/components/shell/AuditShell';
import { LifecycleBadge, SeverityBadge } from '@/components/ui/Badges';
import { apiFetch } from '@/lib/api-client';
import { useAuth } from '@/lib/auth-context';
import { useAppLocale } from '@/lib/intl-provider';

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
  description?: string;
  _count: { evidences: number; retests: number };
}

export function FindingsListRouteView() {
  const params = useParams<{ assessmentId: string }>();
  const assessmentId = params.assessmentId || 'asmt_demo_fintrust_q4';
  const { isClientViewer } = useAuth();
  const { locale } = useAppLocale();
  const isAr = locale === 'ar';

  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<FindingRow | null>(null);
  const [copiedVec, setCopiedVec] = useState(false);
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
      .then((list) => {
        setFindings(list);
        if (list.length > 0 && !selectedFinding) {
          setSelectedFinding(list[1] ?? list[0]);
        }
      })
      .catch(() => setFindings([]))
      .finally(() => setLoading(false));
  }, [assessmentId, severity, status, owaspCategory, search]);

  return (
    <AuditShell activeAssessmentId={assessmentId}>
      <div className="mx-auto max-w-7xl space-y-5">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="font-mono-audit text-[11px] font-bold uppercase tracking-widest text-ink-secondary">
              ASSESSMENT FINDINGS REGISTER
            </p>
            <h1 className="mt-1 font-display text-2xl font-extrabold text-ink-primary">
              {isAr
                ? 'الثغرات الأمنية · Vulnerabilities & PoC Evidence'
                : 'Vulnerabilities & PoC Evidence'}
            </h1>
          </div>

          {!isClientViewer && (
            <Link
              href={`/assessments/${assessmentId}/findings/new`}
              className="inline-flex items-center gap-2 rounded-xl bg-[#0B182E] px-4 py-2.5 font-display text-xs font-bold text-white shadow-sm transition hover:bg-[#14284A] dark:bg-cyan-500 dark:text-slate-950"
            >
              <Plus className="h-4 w-4 text-cyan-300 dark:text-slate-950" />
              {isAr ? 'إضافة ثغرة ودليل PoC' : 'Add Vulnerability & PoC'}
            </Link>
          )}
        </div>

        {/* Rounded Filter Bar */}
        <div className="grid grid-cols-1 gap-3 rounded-2xl border border-border bg-surface p-4 shadow-card md:grid-cols-4">
          <div className="relative">
            <Search className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-secondary" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={
                isAr
                  ? 'بحث عن العنوان، VULN-001، CWE...'
                  : 'Search title, VULN-001, CWE...'
              }
              className="w-full rounded-xl border border-border bg-subtle/60 py-2 pe-3 ps-9 text-xs text-ink-primary focus:border-brand-accent focus:outline-none"
            />
          </div>

          <select
            value={owaspCategory}
            onChange={(e) => setOwaspCategory(e.target.value)}
            className="rounded-xl border border-border bg-subtle/60 px-3 py-2 text-xs font-semibold text-ink-primary"
          >
            <option value="">{isAr ? 'الكل OWASP Top 10' : 'All OWASP Top 10'}</option>
            {OWASP_TOP_10_2021.map((c) => (
              <option key={c.code} value={c.code}>
                {c.code} — {c.nameEn}
              </option>
            ))}
          </select>

          <select
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="rounded-xl border border-border bg-subtle/60 px-3 py-2 text-xs font-semibold text-ink-primary"
          >
            <option value="">{isAr ? 'جميع الحالات' : 'All Statuses'}</option>
            {Object.values(FindingStatus).map((st) => (
              <option key={st} value={st}>
                {st}
              </option>
            ))}
          </select>

          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="rounded-xl border border-border bg-subtle/60 px-3 py-2 text-xs font-semibold text-ink-primary"
          >
            <option value="">{isAr ? 'جميع درجات الخطورة' : 'All Severities'}</option>
            {Object.values(Severity).map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>

        {/* Main Split: Findings Table + Floating Quick Preview Card */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <div className={selectedFinding ? 'lg:col-span-8' : 'lg:col-span-12'}>
            <div className="overflow-x-auto rounded-2xl border border-border bg-surface shadow-card">
              <table className="w-full border-collapse text-start text-xs">
                <thead>
                  <tr className="border-b border-border bg-subtle/60 text-ink-secondary">
                    <th className="px-4 py-3.5 text-start font-bold">
                      {isAr ? 'الكود' : 'Code'}
                    </th>
                    <th className="px-4 py-3.5 text-start font-bold">
                      {isAr ? 'الثغرة الأمنية' : 'Vulnerability'}
                    </th>
                    <th className="px-4 py-3.5 text-start font-bold">OWASP / CWE</th>
                    <th className="px-4 py-3.5 text-start font-bold">
                      {isAr ? 'CVSS والخطورة' : 'CVSS & Severity'}
                    </th>
                    <th className="px-4 py-3.5 text-start font-bold">
                      {isAr ? 'الحالة' : 'Status'}
                    </th>
                    <th className="px-4 py-3.5 text-start font-bold">
                      {isAr ? 'إثبات المفهوم' : 'PoC Evidence'}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {loading ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-8 text-center text-ink-secondary">
                        {isAr ? 'جارٍ تحميل سجل الثغرات...' : 'Loading findings register...'}
                      </td>
                    </tr>
                  ) : findings.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="px-4 py-10 text-center text-ink-secondary">
                        <ShieldAlert className="mx-auto mb-2 h-6 w-6 text-ink-secondary" />
                        {isAr
                          ? 'لا توجد ثغرات مطابقة للتصفية.'
                          : 'No findings match your current filters.'}
                      </td>
                    </tr>
                  ) : (
                    findings.map((f) => {
                      const active = selectedFinding?.id === f.id;
                      return (
                        <tr
                          key={f.id}
                          onClick={() => setSelectedFinding(f)}
                          className={`cursor-pointer transition ${
                            active ? 'bg-brand-soft/60' : 'hover:bg-subtle/40'
                          }`}
                        >
                          <td className="px-4 py-3.5 font-mono-audit font-extrabold text-brand dark:text-cyan-300">
                            {f.findingCode}
                          </td>
                          <td className="px-4 py-3.5">
                            <Link
                              href={`/assessments/${assessmentId}/findings/${f.id}`}
                              onClick={(e) => e.stopPropagation()}
                              className="font-bold text-ink-primary hover:text-brand-accent hover:underline"
                            >
                              {f.title}
                            </Link>
                          </td>
                          <td className="px-4 py-3.5 font-mono-audit text-ink-secondary">
                            {f.owaspCategory}
                            {f.cweId ? ` · ${f.cweId}` : ''}
                          </td>
                          <td className="px-4 py-3.5">
                            <SeverityBadge severity={f.severity} score={f.finalScore} solid />
                          </td>
                          <td className="px-4 py-3.5">
                            <LifecycleBadge status={f.status} />
                          </td>
                          <td className="px-4 py-3.5 font-mono-audit text-ink-secondary">
                            {f._count.evidences} {isAr ? 'إثبات' : 'PoC'}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Quick Preview Card */}
          {selectedFinding && (
            <aside className="lg:col-span-4">
              <div className="sticky top-6 space-y-4 rounded-2xl border border-border bg-surface p-5 shadow-card">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-mono-audit text-xs font-bold text-brand-accent">
                      {selectedFinding.findingCode}
                    </div>
                    <h3 className="mt-0.5 font-display text-sm font-extrabold text-ink-primary">
                      {selectedFinding.title}
                    </h3>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedFinding(null)}
                    className="rounded-lg p-1 text-ink-secondary hover:bg-subtle"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </div>

                {/* Glowing LIVE CVSS Banner */}
                <div className="cvss-dark-card flex items-center justify-center gap-3 rounded-xl px-4 py-3.5 text-white">
                  <span className="rounded bg-teal-400/20 px-2 py-0.5 font-mono-audit text-[10px] font-bold text-teal-300 ring-1 ring-teal-400/40">
                    LIVE
                  </span>
                  <span className="font-mono-audit text-xs font-semibold text-slate-300">CVSS</span>
                  <span className="font-mono-audit text-2xl font-extrabold text-white">
                    {Number(selectedFinding.finalScore).toFixed(1)}
                  </span>
                </div>

                {/* Vector String Box */}
                <div>
                  <div className="mb-1 flex items-center justify-between text-[11px] font-bold text-ink-secondary">
                    <span>CVSS v3.1</span>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard?.writeText(selectedFinding.cvssVector);
                        setCopiedVec(true);
                        setTimeout(() => setCopiedVec(false), 1500);
                      }}
                      className="inline-flex items-center gap-1 text-brand-accent hover:underline"
                    >
                      {copiedVec ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                      {copiedVec ? (isAr ? 'تم النسخ' : 'Copied') : isAr ? 'نسخ' : 'Copy'}
                    </button>
                  </div>
                  <div className="rounded-xl border border-border bg-subtle/60 p-2.5 font-mono-audit text-[11px] break-all text-ink-primary">
                    {selectedFinding.cvssVector}
                  </div>
                </div>

                {/* Dark Terminal PoC Snippet */}
                <div>
                  <div className="mb-1 flex items-center justify-between text-[11px] font-bold text-ink-secondary">
                    <span>HTTP PoC</span>
                    <span className="rounded bg-teal-500/15 px-2 py-0.5 font-mono-audit text-[10px] font-bold text-teal-600 dark:text-teal-300">
                      True Redacted
                    </span>
                  </div>
                  <pre className="overflow-x-auto rounded-xl bg-[#091221] p-3 font-mono-audit text-[11px] leading-relaxed text-cyan-200/90">
{`GET /api/v1/resource HTTP/1.1
Host: api.fintrust.example
Authorization: Bearer [REDACTED]`}
                  </pre>
                </div>

                <Link
                  href={`/assessments/${assessmentId}/findings/${selectedFinding.id}`}
                  className="flex w-full items-center justify-center gap-1.5 rounded-xl bg-[#0B182E] px-4 py-2.5 text-xs font-bold text-white transition hover:bg-[#14284A] dark:bg-cyan-500 dark:text-slate-950"
                >
                  <ExternalLink className="h-3.5 w-3.5" />
                  {isAr ? 'فتح صفحة الثغرة والـ PoC الكاملة' : 'Open Full Finding & PoC'}
                </Link>
              </div>
            </aside>
          )}
        </div>
      </div>
    </AuditShell>
  );
}
