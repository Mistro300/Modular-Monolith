'use client';

import React, { useMemo, useState } from 'react';
import { Clock, Maximize2, Search, ShieldCheck, X } from 'lucide-react';
import type * as echarts from 'echarts';
import { EChartBox } from '@/components/charts/EChartBox';
import {
  ClassificationBadge,
  LifecycleBadge,
  SeverityBadge,
} from '@/components/ui/Badges';
import { useAppLocale } from '@/lib/intl-provider';

export interface ReportPayloadData {
  assessmentTitle: string;
  organizationName: string;
  organizationIndustry?: string | null;
  classification: string;
  methodology: string;
  scopeSummary: string;
  executiveSummary: string;
  startDate: string;
  endDate?: string | null;
  versionLabel: string;
  generatedAt: string;
  team: Array<{ name: string; role: string }>;
  summaryCounts: Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO', number>;
  avgCvssScore: number;
  maxCvssScore: number;
  remediationProgress: number;
  findings: Array<{
    findingCode: string;
    title: string;
    owaspCategory: string;
    cweId?: string | null;
    cvssVector: string;
    finalScore: number;
    severity: string;
    status: string;
    remediationHorizon: string;
    description: string;
    businessImpact: string;
    remediation: string;
    affectedAssets: Array<{ identifier: string; endpoint?: string | null }>;
    evidences: Array<{
      type: string;
      caption?: string | null;
      contentText?: string | null;
      dataUri?: string | null;
      exifStripped?: boolean;
      isRedacted?: boolean;
    }>;
  }>;
}

export function ReportDocumentSheet({
  payload,
  viewMode,
  includeInfo = true,
  includeRawPoc = true,
}: {
  payload: ReportPayloadData;
  viewMode: 'FULL' | 'EXECUTIVE' | 'TECHNICAL';
  includeInfo?: boolean;
  includeRawPoc?: boolean;
}) {
  const { locale } = useAppLocale();
  const isAr = locale === 'ar';

  const [tableSearch, setTableSearch] = useState('');
  const [lightboxImg, setLightboxImg] = useState<{ src: string; caption: string } | null>(null);

  const visibleFindings = useMemo(
    () =>
      payload.findings.filter((f) => {
        if (!includeInfo && f.severity === 'INFO') return false;
        if (tableSearch.trim()) {
          const q = tableSearch.trim().toLowerCase();
          return (
            f.title.toLowerCase().includes(q) ||
            f.findingCode.toLowerCase().includes(q) ||
            f.owaspCategory.toLowerCase().includes(q)
          );
        }
        return true;
      }),
    [payload.findings, includeInfo, tableSearch],
  );

  const immediate = visibleFindings.filter((f) => f.remediationHorizon === 'IMMEDIATE_24_72H');
  const shortTerm = visibleFindings.filter((f) => f.remediationHorizon === 'SHORT_TERM');
  const longTerm = visibleFindings.filter((f) => f.remediationHorizon === 'LONG_TERM');

  const totalCount =
    payload.summaryCounts.CRITICAL +
    payload.summaryCounts.HIGH +
    payload.summaryCounts.MEDIUM +
    payload.summaryCounts.LOW +
    payload.summaryCounts.INFO;

  const severityBarOption = useMemo<echarts.EChartsOption>(
    () => ({
      grid: { left: 40, right: 16, top: 14, bottom: 28 },
      xAxis: { type: 'category', data: ['Critical', 'High', 'Medium', 'Low', 'Info'] },
      yAxis: { type: 'value', minInterval: 1 },
      series: [
        {
          type: 'bar',
          barWidth: 34,
          itemStyle: { borderRadius: [6, 6, 0, 0] },
          data: [
            { value: payload.summaryCounts.CRITICAL, itemStyle: { color: '#991B1B' } },
            { value: payload.summaryCounts.HIGH, itemStyle: { color: '#EA580C' } },
            { value: payload.summaryCounts.MEDIUM, itemStyle: { color: '#EAB308' } },
            { value: payload.summaryCounts.LOW, itemStyle: { color: '#22C55E' } },
            { value: payload.summaryCounts.INFO, itemStyle: { color: '#2563EB' } },
          ],
        },
      ],
    }),
    [payload.summaryCounts],
  );

  const showExecutive = viewMode === 'FULL' || viewMode === 'EXECUTIVE';
  const showTechnical = viewMode === 'FULL' || viewMode === 'TECHNICAL';

  const kpiTiles = [
    {
      ar: 'حرج',
      en: 'CRITICAL',
      val: payload.summaryCounts.CRITICAL,
      bg: 'bg-[#991B1B]',
      barColor: '#991B1B',
    },
    {
      ar: 'عالي',
      en: 'HIGH',
      val: payload.summaryCounts.HIGH,
      bg: 'bg-[#EA580C]',
      barColor: '#EA580C',
    },
    {
      ar: 'متوسط',
      en: 'MEDIUM',
      val: payload.summaryCounts.MEDIUM,
      bg: 'bg-[#EAB308]',
      barColor: '#EAB308',
    },
    {
      ar: 'منخفض',
      en: 'LOW',
      val: payload.summaryCounts.LOW,
      bg: 'bg-[#22C55E]',
      barColor: '#22C55E',
    },
    {
      ar: 'معلومات',
      en: 'INFO',
      val: payload.summaryCounts.INFO,
      bg: 'bg-[#2563EB]',
      barColor: '#2563EB',
    },
  ];

  return (
    <div
      data-report-title={payload.assessmentTitle}
      data-classification={payload.classification}
      className="report-sheet mx-auto max-w-[900px] overflow-hidden rounded-2xl border border-border bg-surface text-ink-primary shadow-card"
    >
      {/* 1. DARK EXECUTIVE COVER BANNER & METADATA STRIP */}
      <section className="report-cover">
        {/* Top Glowing Cyan Accent Bar */}
        <div className="h-1.5 w-full bg-gradient-to-r from-[#0D9488] via-[#22D3EE] to-[#0284C7]" />

        {/* Deep Midnight Navy Header Banner */}
        <div className="bg-gradient-to-br from-[#081224] via-[#0D1C36] to-[#0B1528] px-7 py-6 text-white">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="min-w-0 flex-1">
              <p className="font-mono-audit text-[10px] font-bold uppercase tracking-widest text-cyan-300/90">
                VULNOPS AUDIT ·{' '}
                {viewMode === 'EXECUTIVE'
                  ? 'EXECUTIVE SUMMARY REPORT'
                  : viewMode === 'TECHNICAL'
                    ? 'TECHNICAL FINDINGS REPORT'
                    : 'OFFICIAL SECURITY ASSESSMENT REPORT'}
              </p>
              <h1 className="mt-1.5 font-display text-xl font-extrabold leading-snug text-white sm:text-2xl">
                {payload.assessmentTitle}
              </h1>
            </div>
            <ClassificationBadge level={payload.classification} />
          </div>
        </div>

        {/* Crisp Document Metadata Strip */}
        <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 border-b border-border bg-subtle/60 px-7 py-3 text-xs">
          <div>
            <span className="font-semibold text-ink-secondary">
              {isAr ? 'العميل: ' : 'Client: '}
            </span>
            <span className="font-bold text-ink-primary">{payload.organizationName}</span>
          </div>
          <div>
            <span className="font-semibold text-ink-secondary">
              {isAr ? 'المنهجية: ' : 'Methodology: '}
            </span>
            <span className="font-mono-audit font-bold text-ink-primary">{payload.methodology}</span>
          </div>
          <div>
            <span className="font-semibold text-ink-secondary">
              {isAr ? 'الإصدار: ' : 'Version: '}
            </span>
            <span className="font-mono-audit font-bold text-ink-primary">{payload.versionLabel}</span>
          </div>
          <div>
            <span className="font-semibold text-ink-secondary">
              {isAr ? 'الفترة: ' : 'Period: '}
            </span>
            <span className="font-mono-audit text-ink-primary">
              {payload.startDate.slice(0, 10)}
              {payload.endDate ? ` → ${payload.endDate.slice(0, 10)}` : ''}
            </span>
          </div>
          <div className="w-full border-t border-border/70 pt-2 text-[11px] text-ink-secondary">
            <strong className="text-ink-primary">
              {isAr ? 'فريق التقييم: ' : 'Assessment Team: '}
            </strong>
            {payload.team.map((m) => `${m.name} (${m.role})`).join(' · ') || 'AppSec Audit Team'}
            <span className="mx-2">·</span>
            <span className="font-mono-audit">Generated {payload.generatedAt.slice(0, 10)}</span>
          </div>
        </div>
      </section>

      {/* BODY CONTENT */}
      <div className="space-y-8 p-7">
        {/* 2. EXECUTIVE SUMMARY & 5 SOLID KPI TILES */}
        {showExecutive && (
          <section className="space-y-6">
            <div>
              <h2 className="font-display text-lg font-extrabold text-ink-primary">
                {isAr ? '1. الملخص التنفيذي · Executive Summary' : '1. Executive Summary'}
              </h2>
              <p className="mt-2.5 whitespace-pre-wrap text-sm leading-relaxed text-ink-secondary">
                {payload.executiveSummary}
              </p>
            </div>

            {/* 5 Vibrant Solid Severity KPI Tiles */}
            <div className="space-y-2.5">
              <div className="kpi-grid grid grid-cols-2 gap-3 sm:grid-cols-5">
                {kpiTiles.map((k) => (
                  <div
                    key={k.en}
                    className={`rounded-xl px-3 py-4 text-center text-white shadow-sm ${k.bg}`}
                  >
                    <div className="text-sm font-bold">{isAr ? k.ar : k.en}</div>
                    <div className="mt-1 font-mono-audit text-xs font-extrabold tracking-wide opacity-95">
                      {isAr ? `${k.en} ${k.val}` : k.val}
                    </div>
                  </div>
                ))}
              </div>

              {/* 5-Segment Severity Distribution Indicator Bar */}
              <div className="space-y-1.5 pt-1">
                <div className="flex items-center justify-between text-[11px] font-semibold text-ink-secondary">
                  <span>
                    {isAr ? 'توزيع الخطورة · Severity distribution' : 'Severity distribution'}
                  </span>
                  <span className="font-mono-audit">KPI indicator ({totalCount} total)</span>
                </div>
                <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-subtle">
                  {kpiTiles.map((seg) => {
                    const pct = totalCount > 0 ? (seg.val / totalCount) * 100 : 20;
                    if (totalCount > 0 && seg.val === 0) return null;
                    return (
                      <div
                        key={seg.en}
                        style={{ width: `${pct}%`, backgroundColor: seg.barColor }}
                        className="h-full border-e border-white/40 last:border-e-0"
                        title={`${seg.en}: ${seg.val}`}
                      />
                    );
                  })}
                </div>
              </div>
            </div>

            {/* Print-Safe Vector Chart */}
            <div className="chart-card rounded-2xl border border-border bg-canvas/50 p-4">
              <div className="mb-1 text-xs font-bold text-ink-primary">
                {isAr
                  ? 'مخطط توزيع درجات الخطورة · Severity Distribution Vector Chart'
                  : 'Severity Distribution Overview (Print-Safe Vector Chart)'}
              </div>
              <EChartBox option={severityBarOption} height={185} printSafe />
            </div>

            {/* 2. PRIORITIZED REMEDIATION ROADMAP */}
            <div className="space-y-3">
              <h2 className="font-display text-lg font-extrabold text-ink-primary">
                {isAr
                  ? '2. خارطة طريق المعالجة · Prioritized Roadmap'
                  : '2. Prioritized Remediation Roadmap'}
              </h2>
              <div className="grid grid-cols-1 gap-3.5 md:grid-cols-3">
                {[
                  {
                    arTitle: 'فوري (24-72 ساعة)',
                    enTitle: 'Immediate (24–72h)',
                    iconBg: 'from-[#991B1B] to-[#E11D48]',
                    Icon: Clock,
                    list: immediate,
                  },
                  {
                    arTitle: 'قصير المدى (1-4 أسابيع)',
                    enTitle: 'Short-Term (1–4 weeks)',
                    iconBg: 'from-[#EA580C] to-[#F59E0B]',
                    Icon: Clock,
                    list: shortTerm,
                  },
                  {
                    arTitle: 'تحصين طويل المدى',
                    enTitle: 'Long-Term Hardening',
                    iconBg: 'from-[#0284C7] to-[#2563EB]',
                    Icon: ShieldCheck,
                    list: longTerm,
                  },
                ].map((bucket) => {
                  const Icon = bucket.Icon;
                  return (
                    <div
                      key={bucket.enTitle}
                      className="overflow-hidden rounded-xl border border-border bg-surface shadow-xs"
                    >
                      <div className="border-b border-border bg-subtle/70 px-3 py-1.5 text-center font-mono-audit text-[11px] font-bold text-ink-secondary">
                        Horizon
                      </div>
                      <div className="p-4">
                        <div className="flex items-center justify-between gap-3">
                          <div>
                            <div className="text-xs font-extrabold text-ink-primary">
                              {isAr ? bucket.arTitle : bucket.enTitle}
                            </div>
                            {isAr && (
                              <div className="mt-0.5 text-[11px] font-medium text-ink-secondary">
                                {bucket.enTitle}
                              </div>
                            )}
                          </div>
                          <div
                            className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-gradient-to-br ${bucket.iconBg} text-white shadow-sm`}
                          >
                            <Icon className="h-5 w-5" />
                          </div>
                        </div>

                        {bucket.list.length === 0 ? (
                          <p className="mt-3 border-t border-border/70 pt-2.5 text-[11px] text-ink-secondary">
                            {isAr ? 'لا توجد ثغرات في هذه المرحلة.' : 'No items in this horizon.'}
                          </p>
                        ) : (
                          <ul className="mt-3 space-y-1.5 border-t border-border/70 pt-2.5 text-xs">
                            {bucket.list.map((f) => (
                              <li key={f.findingCode} className="leading-snug">
                                <a
                                  href={`#finding-${f.findingCode}`}
                                  className="font-mono-audit font-bold text-brand hover:underline"
                                >
                                  {f.findingCode}
                                </a>{' '}
                                <span className="text-ink-primary">— {f.title}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* 3. FINDINGS SUMMARY TABLE */}
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2">
                <h2 className="font-display text-lg font-extrabold text-ink-primary">
                  {isAr
                    ? `3. جدول ملخص الثغرات · Findings Summary (${visibleFindings.length})`
                    : `3. Findings Summary Table (${visibleFindings.length})`}
                </h2>
                <div className="no-print relative w-64">
                  <Search className="pointer-events-none absolute start-2.5 top-2 h-3.5 w-3.5 text-ink-secondary" />
                  <input
                    type="text"
                    value={tableSearch}
                    onChange={(e) => setTableSearch(e.target.value)}
                    placeholder={isAr ? 'تصفية سريعة للجدول...' : 'Quick filter table...'}
                    className="w-full rounded-xl border border-border bg-canvas py-1.5 pe-2.5 ps-8 text-xs text-ink-primary focus:border-brand focus:outline-none"
                  />
                </div>
              </div>

              <div className="overflow-x-auto rounded-xl border border-border">
                <table className="w-full border-collapse text-start text-xs">
                  <thead>
                    <tr className="bg-[#0B1528] text-white">
                      <th className="px-3.5 py-2.5 text-start font-bold">
                        {isAr ? 'الكود' : 'Code'}
                      </th>
                      <th className="px-3.5 py-2.5 text-start font-bold">
                        {isAr ? 'عنوان الثغرة' : 'Finding Title'}
                      </th>
                      <th className="px-3.5 py-2.5 text-start font-bold">OWASP</th>
                      <th className="px-3.5 py-2.5 text-start font-bold">CVSS</th>
                      <th className="px-3.5 py-2.5 text-start font-bold">
                        {isAr ? 'الحالة' : 'Status'}
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {visibleFindings.map((f) => (
                      <tr key={f.findingCode} className="hover:bg-subtle/40">
                        <td className="px-3.5 py-2.5 font-mono-audit font-bold text-brand">
                          <a href={`#finding-${f.findingCode}`} className="hover:underline">
                            {f.findingCode}
                          </a>
                        </td>
                        <td className="px-3.5 py-2.5 font-semibold text-ink-primary">{f.title}</td>
                        <td className="px-3.5 py-2.5 font-mono-audit text-ink-secondary">
                          {f.owaspCategory}
                        </td>
                        <td className="px-3.5 py-2.5">
                          <SeverityBadge severity={f.severity} score={f.finalScore} />
                        </td>
                        <td className="px-3.5 py-2.5">
                          <LifecycleBadge status={f.status} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </section>
        )}

        {/* 4. TECHNICAL FINDINGS BREAKDOWN */}
        {showTechnical && (
          <section className="space-y-5">
            <h2 className="border-b border-border pb-2 font-display text-lg font-extrabold text-ink-primary">
              {isAr
                ? '4. التحليل الفني التفصيلي للثغرات · Technical Findings Breakdown'
                : '4. Technical Findings Breakdown'}
            </h2>

            {visibleFindings.map((f) => (
              <article
                key={f.findingCode}
                id={`finding-${f.findingCode}`}
                className="finding-card space-y-3.5 rounded-2xl border border-border border-s-4 border-s-[#0D9488] bg-surface p-5 shadow-xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border pb-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 font-mono-audit text-xs text-ink-secondary">
                      <span className="font-bold text-brand">{f.findingCode}</span>
                      <span>· {f.owaspCategory}</span>
                      {f.cweId && <span>· {f.cweId}</span>}
                    </div>
                    <h3 className="mt-1 font-display text-base font-extrabold text-ink-primary">
                      {f.title}
                    </h3>
                  </div>
                  <div className="flex items-center gap-2">
                    <LifecycleBadge status={f.status} />
                    <SeverityBadge severity={f.severity} score={f.finalScore} />
                  </div>
                </div>

                <div className="rounded-xl bg-subtle/80 px-3 py-2 font-mono-audit text-xs text-ink-primary">
                  {f.cvssVector}
                </div>

                {f.affectedAssets.length > 0 && (
                  <div className="text-xs">
                    <strong className="text-brand">
                      {isAr ? 'الأصول المتأثرة · Affected Assets:' : 'Affected Assets:'}
                    </strong>
                    <ul className="mt-1 list-disc ps-5 font-mono-audit text-[11px] text-ink-secondary">
                      {f.affectedAssets.map((a, idx) => (
                        <li key={idx}>
                          {a.identifier}
                          {a.endpoint ? ` — ${a.endpoint}` : ''}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="space-y-1 text-xs leading-relaxed">
                  <div className="font-bold text-brand">
                    {isAr ? 'الوصف الفني · Technical Description' : 'Technical Description'}
                  </div>
                  <p className="whitespace-pre-wrap text-ink-primary">{f.description}</p>
                </div>

                <div className="space-y-1 text-xs leading-relaxed">
                  <div className="font-bold text-brand">
                    {isAr ? 'أثر الأعمال · Business Impact' : 'Business Impact'}
                  </div>
                  <p className="whitespace-pre-wrap text-ink-primary">{f.businessImpact}</p>
                </div>

                {includeRawPoc && f.evidences.length > 0 && (
                  <div className="space-y-2.5 pt-1">
                    <div className="text-xs font-bold text-brand">
                      {isAr
                        ? 'إثبات المفهوم والأدلة · Proof of Concept & Evidence'
                        : 'Proof of Concept & Evidence'}
                    </div>
                    {f.evidences.map((ev, idx) => (
                      <div
                        key={idx}
                        className="evidence-block overflow-hidden rounded-xl border border-border bg-canvas/70"
                      >
                        <div className="flex items-center justify-between border-b border-border bg-subtle/60 px-3 py-2 text-[11px] font-semibold text-ink-secondary">
                          <span>
                            #{idx + 1} · {ev.caption || ev.type}
                          </span>
                          <div className="flex items-center gap-2">
                            {ev.isRedacted && (
                              <span className="rounded-full bg-[#0D9488]/15 px-2 py-0.5 text-[10px] font-bold text-[#0F766E] dark:text-teal-300">
                                True Redacted
                              </span>
                            )}
                            {ev.exifStripped && (
                              <span className="rounded-full bg-lifecycle-resolvedBg px-2 py-0.5 text-[10px] font-bold text-lifecycle-resolvedFg">
                                ✓ EXIF Stripped
                              </span>
                            )}
                          </div>
                        </div>

                        <div className="p-3">
                          {ev.type === 'SCREENSHOT' && ev.dataUri ? (
                            <div className="relative inline-block">
                              <img
                                src={ev.dataUri}
                                alt={ev.caption || 'Evidence screenshot'}
                                className="max-h-72 rounded-lg border border-border object-contain"
                              />
                              <button
                                type="button"
                                onClick={() =>
                                  setLightboxImg({
                                    src: ev.dataUri!,
                                    caption: ev.caption || 'Evidence Screenshot',
                                  })
                                }
                                className="no-print absolute bottom-2 end-2 inline-flex items-center gap-1 rounded-lg bg-black/75 px-2.5 py-1 text-[10px] font-semibold text-white hover:bg-black"
                              >
                                <Maximize2 className="h-3 w-3" /> {isAr ? 'تكبير' : 'Zoom'}
                              </button>
                            </div>
                          ) : (
                            <pre className="overflow-x-auto whitespace-pre-wrap rounded-xl bg-[#091221] p-3 font-mono-audit text-[11px] leading-relaxed text-slate-100">
                              {ev.contentText}
                            </pre>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                <div className="border-t border-dashed border-border pt-3 text-xs leading-relaxed">
                  <div className="font-bold text-lifecycle-resolvedFg">
                    {isAr ? 'التوصية والمعالجة · Recommended Remediation' : 'Recommended Remediation'}
                  </div>
                  <p className="mt-1 whitespace-pre-wrap text-ink-primary">{f.remediation}</p>
                </div>
              </article>
            ))}
          </section>
        )}

        {/* 5. TECHNICAL APPENDIX */}
        <section className="space-y-3 border-t border-border pt-6 text-xs">
          <h2 className="font-display text-base font-extrabold text-ink-primary">
            {isAr
              ? '5. الملحق الفني — النطاق ومرجع تصنيف CVSS v3.1'
              : '5. Technical Appendix — Scope & CVSS v3.1 Rating Reference'}
          </h2>
          <p className="text-ink-primary">
            <strong>{isAr ? 'نطاق التقييم · Scope:' : 'Assessment Scope:'}</strong>{' '}
            {payload.scopeSummary}
          </p>
          <div className="flex flex-wrap gap-2 pt-1 font-mono-audit text-[11px]">
            <span className="rounded-full bg-[#991B1B] px-2.5 py-0.5 font-bold text-white">
              9.0–10.0 Critical
            </span>
            <span className="rounded-full bg-[#EA580C] px-2.5 py-0.5 font-bold text-white">
              7.0–8.9 High
            </span>
            <span className="rounded-full bg-[#EAB308] px-2.5 py-0.5 font-bold text-white">
              4.0–6.9 Medium
            </span>
            <span className="rounded-full bg-[#22C55E] px-2.5 py-0.5 font-bold text-white">
              0.1–3.9 Low
            </span>
            <span className="rounded-full bg-[#2563EB] px-2.5 py-0.5 font-bold text-white">
              0.0 Info
            </span>
          </div>
        </section>
      </div>

      {/* Lightbox Modal (Web Only) */}
      {lightboxImg && (
        <div
          onClick={() => setLightboxImg(null)}
          className="no-print fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-6"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="max-h-[90vh] max-w-4xl overflow-hidden rounded-2xl bg-surface p-4 shadow-2xl"
          >
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-semibold text-ink-primary">{lightboxImg.caption}</span>
              <button
                type="button"
                onClick={() => setLightboxImg(null)}
                className="rounded-lg p-1 text-ink-secondary hover:bg-subtle"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <img
              src={lightboxImg.src}
              alt={lightboxImg.caption}
              className="max-h-[80vh] w-auto rounded-lg object-contain"
            />
          </div>
        </div>
      )}
    </div>
  );
}
