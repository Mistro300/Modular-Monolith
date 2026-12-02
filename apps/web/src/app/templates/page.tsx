'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  ArrowUpRight,
  KeyRound,
  Layers,
  Lock,
  Plus,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  Syringe,
} from 'lucide-react';
import { OWASP_TOP_10_2021 } from '@vulnops/shared-types';
import { AuditShell } from '@/components/shell/AuditShell';
import { SeverityBadge } from '@/components/ui/Badges';
import { apiFetch } from '@/lib/api-client';
import { useAppLocale } from '@/lib/intl-provider';

interface TemplateRow {
  id: string;
  slug: string;
  title: string;
  titleAr?: string | null;
  owaspCategory: string;
  cweId: string;
  defaultCvssVector: string;
  defaultSeverity: string;
  descriptionTpl: string;
  remediationTpl: string;
}

function getTemplateIconMeta(owaspCategory: string, severity: string) {
  const sev = severity.toUpperCase();
  const gradient =
    sev === 'CRITICAL'
      ? 'from-[#7F1D1D] via-[#991B1B] to-[#BE123C]'
      : sev === 'HIGH'
        ? 'from-[#9A3412] via-[#C2410C] to-[#EA580C]'
        : sev === 'MEDIUM'
          ? 'from-[#92400E] via-[#B45309] to-[#D97706]'
          : 'from-[#0F766E] via-[#0D9488] to-[#14B8A6]';

  if (owaspCategory.startsWith('A01')) return { gradient, Icon: Lock };
  if (owaspCategory.startsWith('A02')) return { gradient, Icon: KeyRound };
  if (owaspCategory.startsWith('A03')) return { gradient, Icon: Syringe };
  if (owaspCategory.startsWith('A06')) return { gradient, Icon: Layers };
  return { gradient, Icon: ShieldAlert };
}

function TemplatesLibraryContent() {
  const { locale } = useAppLocale();
  const isAr = locale === 'ar';

  const [templates, setTemplates] = useState<TemplateRow[]>([]);
  const [owaspCategory, setOwaspCategory] = useState('');
  const [search, setSearch] = useState('');
  const [activeAssessmentId, setActiveAssessmentId] = useState('asmt_demo_fintrust_q4');

  useEffect(() => {
    apiFetch<Array<{ id: string }>>('/assessments')
      .then((list) => {
        if (list?.[0]?.id) setActiveAssessmentId(list[0].id);
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    const params = new URLSearchParams();
    if (owaspCategory) params.set('owaspCategory', owaspCategory);
    if (search.trim()) params.set('search', search.trim());
    apiFetch<TemplateRow[]>(`/templates?${params.toString()}`)
      .then(setTemplates)
      .catch(() => setTemplates([]));
  }, [owaspCategory, search]);

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      {/* Header */}
      <div className="space-y-1">
        <p className="font-mono-audit text-[11px] font-bold uppercase tracking-widest text-ink-secondary">
          KNOWLEDGE BASE
        </p>
        <h1 className="font-display text-2xl font-extrabold tracking-tight text-ink-primary sm:text-3xl">
          {isAr
            ? 'مكتبة قوالب OWASP · OWASP Top 10:2021'
            : 'OWASP Top 10:2021 Vulnerability Templates'}
        </h1>
      </div>

      {/* Rounded Filter & Search Toolbar */}
      <div className="flex flex-wrap items-center gap-3 rounded-2xl border border-border bg-surface p-3 shadow-card">
        <div className="relative min-w-[240px] flex-1">
          <Search className="pointer-events-none absolute start-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-secondary" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={
              isAr
                ? 'بحث بالعنوان أو CWE أو تصنيف OWASP...'
                : 'Search by title, CWE, or OWASP category...'
            }
            className="w-full rounded-xl border border-border bg-canvas py-2 pe-3.5 ps-10 text-xs text-ink-primary placeholder:text-ink-secondary/70 focus:border-brand focus:outline-none"
          />
        </div>

        <select
          value={owaspCategory}
          onChange={(e) => setOwaspCategory(e.target.value)}
          className="rounded-xl border border-border bg-canvas px-3.5 py-2 text-xs font-semibold text-ink-primary focus:border-brand focus:outline-none"
        >
          <option value="">{isAr ? 'جميع تصنيفات OWASP' : 'All OWASP Categories'}</option>
          {OWASP_TOP_10_2021.map((c) => (
            <option key={c.code} value={c.code}>
              {c.code} — {c.nameEn}
            </option>
          ))}
        </select>

        {(search || owaspCategory) && (
          <button
            type="button"
            onClick={() => {
              setSearch('');
              setOwaspCategory('');
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-border bg-canvas px-3 py-2 text-xs font-semibold text-ink-secondary hover:border-brand hover:text-ink-primary"
          >
            <SlidersHorizontal className="h-3.5 w-3.5" />
            {isAr ? 'إعادة ضبط' : 'Reset'}
          </button>
        )}
      </div>

      {/* 3-Column OWASP Template Cards Grid */}
      <div className="grid grid-cols-1 gap-5 md:grid-cols-2 lg:grid-cols-3">
        {templates.map((tpl) => {
          const { gradient, Icon } = getTemplateIconMeta(tpl.owaspCategory, tpl.defaultSeverity);
          const shortCode = tpl.owaspCategory.split(':')[0];

          return (
            <article
              key={tpl.id}
              className="flex flex-col justify-between rounded-2xl border border-border bg-surface p-5 shadow-card transition hover:-translate-y-0.5 hover:border-brand/50"
            >
              <div className="space-y-3">
                {/* Top Row: OWASP/CWE Pill + Vibrant Squircle Icon */}
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <span className="inline-flex items-center rounded-md bg-subtle px-2 py-0.5 font-mono-audit text-[10px] font-bold text-ink-secondary">
                      {tpl.owaspCategory} · {tpl.cweId}
                    </span>
                    <h2 className="font-display text-base font-extrabold leading-snug text-ink-primary">
                      {isAr ? tpl.titleAr || tpl.title : tpl.title}
                    </h2>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {isAr && tpl.titleAr && (
                        <span className="text-xs font-semibold text-ink-secondary">{tpl.title}</span>
                      )}
                      <span className="rounded bg-[#0F1E3A] px-1.5 py-0.5 font-mono-audit text-[10px] font-bold text-white dark:bg-cyan-500/20 dark:text-cyan-300">
                        {shortCode}
                      </span>
                      <SeverityBadge severity={tpl.defaultSeverity} />
                    </div>
                  </div>

                  <div
                    className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl bg-gradient-to-br ${gradient} text-white shadow-md`}
                  >
                    <Icon className="h-5 w-5" />
                  </div>
                </div>

                {/* Short Description */}
                <p className="line-clamp-2 text-xs leading-relaxed text-ink-secondary">
                  {tpl.descriptionTpl}
                </p>

                {/* Monospace CVSS Vector Bar */}
                <div className="truncate rounded-xl bg-subtle/80 px-3 py-2 font-mono-audit text-[11px] font-medium text-ink-primary">
                  {tpl.defaultCvssVector}
                </div>
              </div>

              {/* Footer CTA */}
              <div className="mt-4 flex items-center justify-between gap-2 border-t border-border pt-3.5">
                <Link
                  href={`/assessments/${activeAssessmentId}/findings/new?template=${encodeURIComponent(tpl.id)}`}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-border bg-canvas px-3.5 py-1.5 text-xs font-bold text-ink-primary transition hover:border-brand hover:bg-[#0B182E] hover:text-white dark:hover:bg-cyan-500 dark:hover:text-[#071120]"
                >
                  <Plus className="h-3.5 w-3.5" />
                  {isAr ? 'استخدام القالب' : 'Use Template'}
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </Link>
                <span className="font-mono-audit text-[10px] font-semibold text-ink-secondary">
                  CVSS v3.1
                </span>
              </div>
            </article>
          );
        })}
      </div>

      {templates.length === 0 && (
        <div className="rounded-2xl border border-border bg-surface p-10 text-center text-sm text-ink-secondary shadow-card">
          {isAr
            ? 'لا توجد قوالب مطابقة لمعايير البحث الحالية.'
            : 'No templates match your current search criteria.'}
        </div>
      )}
    </div>
  );
}

export default function TemplatesPage() {
  return (
    <AuditShell>
      <TemplatesLibraryContent />
    </AuditShell>
  );
}
