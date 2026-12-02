'use client';

import React, { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  FileBarChart2,
  Filter,
  Gauge,
  Layers,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { FindingStatus, Severity } from '@vulnops/shared-types';
import type * as echarts from 'echarts';
import { EChartBox } from '@/components/charts/EChartBox';
import {
  ClassificationBadge,
  LifecycleBadge,
  SeverityBadge,
} from '@/components/ui/Badges';
import { apiFetch } from '@/lib/api-client';
import { useAuth } from '@/lib/auth-context';
import { useAppLocale } from '@/lib/intl-provider';

interface DashboardData {
  assessment: {
    id: string;
    title: string;
    classification: string;
    status: string;
    organization: { id: string; name: string };
  };
  assets: Array<{ id: string; identifier: string; assetType: string }>;
  kpis: {
    totalFindings: number;
    severityCounts: Record<Severity, number>;
    avgCvssScore: number;
    maxCvssScore: number;
    remediationProgress: number;
    overallRiskScore: number;
    overallRiskLabel: string;
  };
  owaspCoverage: Array<{ code: string; nameEn: string; nameAr: string; count: number }>;
  severityVsStatus: Record<Severity, { open: number; closed: number }>;
  topVulnerableAssets: Array<{
    assetId: string;
    identifier: string;
    assetType: string;
    total: number;
    critical: number;
    high: number;
    maxCvss: number;
  }>;
  priorityFindings: Array<{
    id: string;
    findingCode: string;
    title: string;
    owaspCategory: string;
    finalScore: number;
    severity: Severity;
    status: FindingStatus;
    remediationHorizon: string;
  }>;
}

export function SeverityDashboard({ assessmentId }: { assessmentId: string }) {
  const { isClientViewer } = useAuth();
  const { locale } = useAppLocale();
  const isAr = locale === 'ar';

  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState('');
  const [assetFilter, setAssetFilter] = useState('');

  useEffect(() => {
    const params = new URLSearchParams();
    if (statusFilter) params.set('status', statusFilter);
    if (assetFilter) params.set('assetId', assetFilter);

    setLoading(true);
    apiFetch<DashboardData>(`/assessments/${assessmentId}/dashboard?${params.toString()}`)
      .then(setData)
      .catch(() => setData(null))
      .finally(() => setLoading(false));
  }, [assessmentId, statusFilter, assetFilter]);

  const riskGaugeOption = useMemo<echarts.EChartsOption>(() => {
    const score = data?.kpis.overallRiskScore ?? 0;
    return {
      series: [
        {
          type: 'gauge',
          startAngle: 195,
          endAngle: -15,
          min: 0,
          max: 100,
          radius: '108%',
          center: ['50%', '72%'],
          progress: {
            show: true,
            width: 13,
            roundCap: true,
            itemStyle: {
              color: {
                type: 'linear',
                x: 0,
                y: 0,
                x2: 1,
                y2: 0,
                colorStops: [
                  { offset: 0, color: '#0F2C4C' },
                  { offset: 0.45, color: '#14B8A6' },
                  { offset: 1, color: '#F59E0B' },
                ],
              },
            },
          },
          axisLine: {
            roundCap: true,
            lineStyle: { width: 13, color: [[1, 'rgba(148,163,184,0.22)']] },
          },
          pointer: { show: false },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          detail: {
            valueAnimation: false,
            offsetCenter: [0, '-8%'],
            fontSize: 28,
            fontWeight: 800,
            fontFamily: 'JetBrains Mono, monospace',
            color: 'inherit',
            formatter: '{value}',
          },
          data: [{ value: score }],
        },
      ],
    };
  }, [data]);

  const owaspChartOption = useMemo<echarts.EChartsOption>(() => {
    const rows = data?.owaspCoverage ?? [];
    return {
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      grid: { left: 78, right: 20, top: 8, bottom: 24 },
      xAxis: {
        type: 'value',
        minInterval: 1,
        splitLine: { lineStyle: { color: 'rgba(148,163,184,0.16)' } },
        axisLabel: { color: '#64748B', fontFamily: 'JetBrains Mono, monospace', fontSize: 10 },
      },
      yAxis: {
        type: 'category',
        inverse: true,
        data: rows.map((r) => r.code.split(':')[0]),
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: { color: '#64748B', fontFamily: 'JetBrains Mono, monospace', fontSize: 11, fontWeight: 700 },
      },
      series: [
        {
          name: isAr ? 'الثغرات' : 'Findings',
          type: 'bar',
          barWidth: 11,
          showBackground: true,
          backgroundStyle: { color: 'rgba(148,163,184,0.12)', borderRadius: 6 },
          data: rows.map((r) => r.count),
          itemStyle: {
            borderRadius: 6,
            color: {
              type: 'linear',
              x: 0,
              y: 0,
              x2: 1,
              y2: 0,
              colorStops: [
                { offset: 0, color: '#0F2442' },
                { offset: 0.65, color: '#0D9488' },
                { offset: 1, color: '#22D3EE' },
              ],
            },
          },
        },
      ],
    };
  }, [data, isAr]);

  const sevStatusOption = useMemo<echarts.EChartsOption>(() => {
    const map = data?.severityVsStatus;
    const keys: Severity[] = [
      Severity.CRITICAL,
      Severity.HIGH,
      Severity.MEDIUM,
      Severity.LOW,
      Severity.INFO,
    ];
    return {
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      legend: { bottom: 0, textStyle: { color: '#64748B', fontSize: 11 } },
      grid: { left: 36, right: 16, top: 14, bottom: 36 },
      xAxis: {
        type: 'category',
        data: keys,
        axisLine: { lineStyle: { color: 'rgba(148,163,184,0.25)' } },
        axisLabel: { color: '#64748B', fontFamily: 'JetBrains Mono, monospace', fontSize: 10 },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        splitLine: { lineStyle: { color: 'rgba(148,163,184,0.16)' } },
        axisLabel: { color: '#64748B', fontFamily: 'JetBrains Mono, monospace', fontSize: 10 },
      },
      series: [
        {
          name: isAr ? 'مفتوحة (Open)' : 'Open',
          type: 'bar',
          barWidth: 18,
          itemStyle: { color: '#0F2C4C', borderRadius: [5, 5, 0, 0] },
          data: keys.map((k) => map?.[k]?.open ?? 0),
        },
        {
          name: isAr ? 'مغلقة / محلولة (Closed)' : 'Closed / Resolved',
          type: 'bar',
          barWidth: 18,
          itemStyle: { color: '#14B8A6', borderRadius: [5, 5, 0, 0] },
          data: keys.map((k) => map?.[k]?.closed ?? 0),
        },
      ],
    };
  }, [data, isAr]);

  if (loading) {
    return (
      <div className="mx-auto max-w-7xl space-y-5">
        <div className="h-16 animate-pulse rounded-2xl bg-surface" />
        <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-36 animate-pulse rounded-2xl border border-border bg-surface" />
          ))}
        </div>
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="h-72 animate-pulse rounded-2xl border border-border bg-surface" />
          <div className="h-72 animate-pulse rounded-2xl border border-border bg-surface" />
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="rounded-2xl border border-border bg-surface p-10 text-center text-sm text-ink-secondary">
        {isAr
          ? 'تعذّر تحميل بيانات لوحة ملخص الخطورة لهذا المشروع.'
          : 'Failed to load severity dashboard data for this assessment.'}
      </div>
    );
  }

  const { kpis } = data;
  const riskLabel = isAr
    ? kpis.overallRiskLabel === 'CRITICAL'
      ? 'حرجة'
      : kpis.overallRiskLabel === 'HIGH'
        ? 'عالية'
        : kpis.overallRiskLabel === 'MODERATE'
          ? 'متوسطة'
          : 'منخفضة'
    : kpis.overallRiskLabel === 'CRITICAL'
      ? 'Critical'
      : kpis.overallRiskLabel === 'HIGH'
        ? 'High'
        : kpis.overallRiskLabel === 'MODERATE'
          ? 'Moderate'
          : 'Low';

  return (
    <div className="mx-auto max-w-7xl space-y-5">
      {/* Top Executive Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="font-display text-xl font-extrabold text-ink-primary sm:text-2xl">
            {data.assessment.title}
          </h1>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <span className="rounded-full bg-subtle px-3 py-0.5 font-display text-xs font-bold text-ink-primary">
              {data.assessment.organization.name}
            </span>
            <ClassificationBadge level={data.assessment.classification} />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link
            href={`/assessments/${assessmentId}/report`}
            className="inline-flex items-center gap-1.5 rounded-xl border border-border bg-surface px-3.5 py-2 text-xs font-bold text-ink-primary shadow-xs transition hover:border-brand-accent"
          >
            <FileBarChart2 className="h-4 w-4 text-brand-accent" />
            {isAr ? 'التقرير النهائي و PDF' : 'Final Report & PDF'}
          </Link>
          {!isClientViewer && (
            <>
              <Link
                href={`/assessments/${assessmentId}/import`}
                className="inline-flex items-center gap-1.5 rounded-xl border border-border bg-surface px-3.5 py-2 text-xs font-bold text-ink-primary shadow-xs transition hover:border-brand-accent"
              >
                <Upload className="h-4 w-4 text-brand-accent" />
                {isAr ? 'استيراد فحص' : 'Import Scan'}
              </Link>
              <Link
                href={`/assessments/${assessmentId}/findings/new`}
                className="inline-flex items-center gap-1.5 rounded-xl bg-[#0B182E] px-4 py-2 text-xs font-bold text-white shadow-sm transition hover:bg-[#14284A] dark:bg-gradient-to-r dark:from-cyan-400 dark:to-indigo-500 dark:text-slate-950"
              >
                <Plus className="h-4 w-4" />
                {isAr ? 'ثغرة جديدة' : 'New Finding'}
              </Link>
            </>
          )}
        </div>
      </div>

      {/* Compact Filter Strip */}
      <div className="flex flex-wrap items-center gap-2.5">
        <span className="inline-flex items-center gap-1.5 rounded-xl border border-border bg-surface px-3 py-1.5 text-xs font-bold text-ink-secondary shadow-xs">
          <Filter className="h-3.5 w-3.5 text-brand-accent" />
          {isAr ? 'تصفية' : 'Filter'}
        </span>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-xl border border-border bg-surface px-3 py-1.5 text-xs font-semibold text-ink-primary shadow-xs focus:border-brand-accent focus:outline-none"
        >
          <option value="">{isAr ? 'جميع حالات المعالجة' : 'All Remediation Statuses'}</option>
          {Object.values(FindingStatus).map((st) => (
            <option key={st} value={st}>
              {st}
            </option>
          ))}
        </select>

        <select
          value={assetFilter}
          onChange={(e) => setAssetFilter(e.target.value)}
          className="rounded-xl border border-border bg-surface px-3 py-1.5 font-mono-audit text-xs font-semibold text-ink-primary shadow-xs focus:border-brand-accent focus:outline-none"
        >
          <option value="">
            {isAr
              ? `كل الأصول (${data.assets.length})`
              : `All Scoped Assets (${data.assets.length})`}
          </option>
          {data.assets.map((a) => (
            <option key={a.id} value={a.id}>
              {a.identifier}
            </option>
          ))}
        </select>

        {(statusFilter || assetFilter) && (
          <button
            type="button"
            onClick={() => {
              setStatusFilter('');
              setAssetFilter('');
            }}
            className="text-xs font-bold text-brand-accent hover:underline"
          >
            {isAr ? 'إعادة ضبط' : 'Reset'}
          </button>
        )}
      </div>

      {kpis.totalFindings === 0 ? (
        <div className="rounded-2xl border border-dashed border-border bg-surface p-12 text-center">
          <ShieldAlert className="mx-auto mb-2 h-8 w-8 text-ink-secondary" />
          <p className="text-sm font-bold text-ink-primary">
            {isAr
              ? 'لا توجد ثغرات مطابقة للتصفية الحالية.'
              : 'No findings match the current filter.'}
          </p>
        </div>
      ) : (
        <>
          {/* 4 Rounded KPI Cards */}
          <div className="kpi-grid grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {/* 1. Overall Risk Gauge */}
            <div className="rounded-2xl border border-border bg-surface p-4 shadow-card">
              <div className="flex items-center justify-between">
                <span className="text-xs font-extrabold text-ink-primary">
                  {isAr ? 'حالة الخطورة العامة' : 'Overall Risk Posture'}
                </span>
                <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-[#0F2442] to-[#0D9488] text-cyan-200">
                  <Gauge className="h-4 w-4" />
                </span>
              </div>
              <div className="relative text-ink-primary">
                <EChartBox option={riskGaugeOption} height={106} />
                <div className="-mt-3 text-center">
                  <span className="inline-block rounded-full bg-amber-400/90 px-3 py-0.5 text-[11px] font-extrabold text-slate-900">
                    {riskLabel}
                  </span>
                </div>
              </div>
            </div>

            {/* 2. Total Findings + Compact Pills */}
            <div className="flex flex-col justify-between rounded-2xl border border-border bg-surface p-4 shadow-card">
              <div className="flex items-center justify-between">
                <span className="text-xs font-extrabold text-ink-primary">
                  {isAr ? 'إجمالي الثغرات' : 'Total Findings'}
                </span>
                <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-[#1E3A5F] to-[#3B82F6] text-sky-100">
                  <Layers className="h-4 w-4" />
                </span>
              </div>
              <div className="my-2 font-mono-audit text-3xl font-extrabold text-ink-primary">
                {kpis.totalFindings}
              </div>
              <div className="flex flex-wrap gap-1.5 font-mono-audit text-[10px] font-bold">
                <span className="rounded-full bg-[#A11D33] px-2.5 py-0.5 text-white">
                  CRIT:{kpis.severityCounts.CRITICAL}
                </span>
                <span className="rounded-full bg-[#EA580C] px-2.5 py-0.5 text-white">
                  HIGH:{kpis.severityCounts.HIGH}
                </span>
                <span className="rounded-full bg-[#F59E0B] px-2.5 py-0.5 text-slate-950">
                  MED:{kpis.severityCounts.MEDIUM}
                </span>
                <span className="rounded-full bg-[#22C55E]/25 px-2.5 py-0.5 text-emerald-700 dark:text-emerald-300">
                  LOW:{kpis.severityCounts.LOW}
                </span>
                <span className="rounded-full bg-sky-500/20 px-2.5 py-0.5 text-sky-700 dark:text-sky-300">
                  INFO:{kpis.severityCounts.INFO}
                </span>
              </div>
            </div>

            {/* 3. CVSS v3.1 Metrics */}
            <div className="flex flex-col justify-between rounded-2xl border border-border bg-surface p-4 shadow-card">
              <div className="flex items-center justify-between">
                <span className="text-xs font-extrabold text-ink-primary">
                  {isAr ? 'مقاييس CVSS v3.1' : 'CVSS v3.1 Metrics'}
                </span>
                <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-[#0F2442] to-[#1D4ED8] text-blue-100">
                  <ShieldCheck className="h-4 w-4" />
                </span>
              </div>
              <div className="mt-3 space-y-1.5">
                <div className="flex items-baseline justify-between">
                  <span className="text-xs font-semibold text-ink-secondary">
                    {isAr ? 'الأعلى (Max):' : 'Highest (Max):'}
                  </span>
                  <span className="font-mono-audit text-2xl font-extrabold text-ink-primary">
                    {kpis.maxCvssScore.toFixed(1)}
                  </span>
                </div>
                <div className="flex items-baseline justify-between border-t border-border pt-1.5">
                  <span className="text-xs font-semibold text-ink-secondary">
                    {isAr ? 'المتوسط (Avg):' : 'Average (Avg):'}
                  </span>
                  <span className="font-mono-audit text-lg font-bold text-brand-accent">
                    {kpis.avgCvssScore.toFixed(1)}
                  </span>
                </div>
              </div>
            </div>

            {/* 4. Remediation Progress */}
            <div className="flex flex-col justify-between rounded-2xl border border-border bg-surface p-4 shadow-card">
              <div className="flex items-center justify-between">
                <span className="text-xs font-extrabold text-ink-primary">
                  {isAr ? 'تقدم معالجة الثغرات' : 'Remediation Progress'}
                </span>
                <span className="flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-br from-[#0F2C4C] to-[#0D9488] text-teal-200">
                  <Activity className="h-4 w-4" />
                </span>
              </div>
              <div className="my-2 font-mono-audit text-3xl font-extrabold text-ink-primary">
                {kpis.remediationProgress}%
              </div>
              <div className="h-3 w-full overflow-hidden rounded-full bg-subtle">
                <div
                  style={{ width: `${kpis.remediationProgress}%` }}
                  className="h-full rounded-full bg-gradient-to-r from-[#0F2C4C] via-[#0D9488] to-[#2DD4BF] shadow-[0_0_12px_rgba(45,212,191,0.55)]"
                />
              </div>
            </div>
          </div>

          {/* 2 Apache ECharts Cards */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <div className="chart-card rounded-2xl border border-border bg-surface p-5 shadow-card">
              <h2 className="mb-3 font-display text-sm font-extrabold text-ink-primary">
                {isAr ? (
                  <>
                    توزيع أهم 10 ثغرات <span className="font-mono-audit text-brand-accent">OWASP:2021</span>
                  </>
                ) : (
                  <>
                    <span className="font-mono-audit text-brand-accent">OWASP Top 10:2021</span> Distribution
                  </>
                )}
              </h2>
              <EChartBox option={owaspChartOption} height={260} />
            </div>

            <div className="chart-card rounded-2xl border border-border bg-surface p-5 shadow-card">
              <h2 className="mb-3 font-display text-sm font-extrabold text-ink-primary">
                {isAr
                  ? 'الخطورة مقابل حالة المعالجة (مفتوحة ضد مغلقة)'
                  : 'Severity vs. Remediation Status (Open vs. Closed)'}
              </h2>
              <EChartBox option={sevStatusOption} height={260} />
            </div>
          </div>

          {/* Bottom 2 Cards: Priority Findings + Top Vulnerable Assets */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            {/* Priority Findings */}
            <div className="rounded-2xl border border-border bg-surface p-5 shadow-card">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="font-display text-sm font-extrabold text-ink-primary">
                  {isAr ? 'الثغرات الحرجة والعالية ذات الأولوية' : 'Priority Critical & High Findings'}
                </h2>
                <Link
                  href={`/assessments/${assessmentId}/findings`}
                  className="text-xs font-bold text-brand-accent hover:underline"
                >
                  {isAr ? 'عرض الكل ←' : 'View All →'}
                </Link>
              </div>
              <div className="divide-y divide-border">
                {data.priorityFindings.map((f) => (
                  <Link
                    key={f.id}
                    href={`/assessments/${assessmentId}/findings/${f.id}`}
                    className="flex items-center justify-between gap-3 py-3 transition hover:bg-subtle/40"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-mono-audit text-xs font-extrabold text-brand dark:text-cyan-300">
                          {f.findingCode}
                        </span>
                        <LifecycleBadge status={f.status} />
                      </div>
                      <div className="mt-0.5 truncate text-xs font-bold text-ink-primary">
                        {f.title}
                      </div>
                    </div>
                    <SeverityBadge severity={f.severity} score={f.finalScore} solid />
                  </Link>
                ))}
              </div>
            </div>

            {/* Top Vulnerable Assets */}
            <div className="rounded-2xl border border-border bg-surface p-5 shadow-card">
              <h2 className="mb-3 font-display text-sm font-extrabold text-ink-primary">
                {isAr ? 'الأصول الأكثر عرضة للخطر' : 'Top Vulnerable Assets'}
              </h2>
              <div className="divide-y divide-border">
                {data.topVulnerableAssets.map((a) => {
                  const tag =
                    a.critical > 0
                      ? {
                          text: isAr ? 'معرضة بشدة' : 'Critical Exposure',
                          cls: 'text-severity-criticalFg',
                        }
                      : a.high > 0 || a.maxCvss >= 5
                        ? {
                            text: isAr ? 'أولوية متابعة' : 'High Priority',
                            cls: 'text-severity-highFg',
                          }
                        : {
                            text: isAr ? 'مراقبة دورية' : 'Routine Monitoring',
                            cls: 'text-ink-secondary',
                          };
                  return (
                    <div
                      key={a.assetId}
                      className="flex items-center justify-between gap-3 py-3 text-xs"
                    >
                      <span className="font-mono-audit font-bold text-ink-primary">
                        {a.identifier.replace(/^https?:\/\//, '')}
                      </span>
                      <div className="flex items-center gap-3">
                        <span className={`font-bold ${tag.cls}`}>{tag.text}</span>
                        <span className="rounded-full bg-subtle px-2.5 py-0.5 font-mono-audit text-[11px] font-bold text-ink-primary">
                          CVSS {a.maxCvss.toFixed(1)}
                        </span>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
