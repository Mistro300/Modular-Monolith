'use client';

import React, { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import {
  FileBarChart2,
  Plus,
  Server,
  ShieldAlert,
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
    const color =
      score >= 70 ? '#991B1B' : score >= 40 ? '#C2410C' : score >= 15 ? '#D97706' : '#047857';
    return {
      series: [
        {
          type: 'gauge',
          startAngle: 180,
          endAngle: 0,
          min: 0,
          max: 100,
          radius: '105%',
          center: ['50%', '74%'],
          progress: { show: true, width: 14, itemStyle: { color } },
          axisLine: { lineStyle: { width: 14, color: [[1, '#EEF1F5']] } },
          pointer: { show: false },
          axisTick: { show: false },
          splitLine: { show: false },
          axisLabel: { show: false },
          detail: {
            valueAnimation: false,
            offsetCenter: [0, '-12%'],
            fontSize: 26,
            fontWeight: 700,
            fontFamily: 'JetBrains Mono, monospace',
            color,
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
      grid: { left: 90, right: 24, top: 10, bottom: 24 },
      xAxis: { type: 'value', minInterval: 1 },
      yAxis: {
        type: 'category',
        inverse: true,
        data: rows.map((r) => r.code),
        axisLabel: { fontFamily: 'JetBrains Mono, monospace', fontSize: 11 },
      },
      series: [
        {
          name: 'Findings',
          type: 'bar',
          barWidth: 14,
          data: rows.map((r) => r.count),
          itemStyle: { color: '#1E3A5F', borderRadius: [0, 4, 4, 0] },
        },
      ],
    };
  }, [data]);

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
      legend: { bottom: 0, textStyle: { fontSize: 11 } },
      grid: { left: 40, right: 16, top: 14, bottom: 38 },
      xAxis: { type: 'category', data: keys },
      yAxis: { type: 'value', minInterval: 1 },
      series: [
        {
          name: 'Open',
          type: 'bar',
          stack: 'total',
          barWidth: 28,
          itemStyle: { color: '#C2410C' },
          data: keys.map((k) => map?.[k]?.open ?? 0),
        },
        {
          name: 'Closed / Resolved',
          type: 'bar',
          stack: 'total',
          barWidth: 28,
          itemStyle: { color: '#047857' },
          data: keys.map((k) => map?.[k]?.closed ?? 0),
        },
      ],
    };
  }, [data]);

  if (loading) {
    return (
      <div className="mx-auto max-w-7xl space-y-5">
        <div className="h-16 animate-pulse rounded-lg bg-surface" />
        <div className="grid grid-cols-1 gap-4 md:grid-cols-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-32 animate-pulse rounded-lg border border-border bg-surface" />
          ))}
        </div>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="h-72 animate-pulse rounded-lg border border-border bg-surface" />
          <div className="h-72 animate-pulse rounded-lg border border-border bg-surface" />
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div className="rounded-lg border border-border bg-surface p-10 text-center text-sm text-ink-secondary">
        Unable to load dashboard analytics for this assessment.
      </div>
    );
  }

  const { kpis } = data;

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      {/* Header & Quick Actions */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-border pb-4">
        <div>
          <div className="flex items-center gap-2">
            <span className="font-mono-audit text-xs font-semibold text-brand">
              {data.assessment.organization.name}
            </span>
            <ClassificationBadge level={data.assessment.classification} />
          </div>
          <h1 className="mt-1 font-display text-2xl font-bold text-ink-primary">
            {data.assessment.title}
          </h1>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {!isClientViewer && (
            <>
              <Link
                href={`/assessments/${assessmentId}/findings/new`}
                className="inline-flex items-center gap-1.5 rounded-md bg-brand px-3.5 py-2 text-xs font-semibold text-white hover:bg-brand-hover"
              >
                <Plus className="h-4 w-4" /> New Finding
              </Link>
              <Link
                href={`/assessments/${assessmentId}/import`}
                className="inline-flex items-center gap-1.5 rounded-md border border-border bg-surface px-3.5 py-2 text-xs font-semibold text-ink-primary hover:border-brand"
              >
                <Upload className="h-4 w-4 text-brand" /> Import Scan
              </Link>
            </>
          )}
          <Link
            href={`/assessments/${assessmentId}/report`}
            className="inline-flex items-center gap-1.5 rounded-md border border-brand bg-brand-soft px-3.5 py-2 text-xs font-semibold text-brand hover:bg-brand hover:text-white"
          >
            <FileBarChart2 className="h-4 w-4" /> Final Report &amp; PDF
          </Link>
        </div>
      </div>

      {/* Global Filter Bar */}
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-border bg-surface p-3">
        <span className="text-xs font-semibold text-ink-secondary">Filter Posture:</span>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="rounded-md border border-border bg-canvas px-3 py-1.5 text-xs text-ink-primary"
        >
          <option value="">All Lifecycle Statuses</option>
          {Object.values(FindingStatus).map((st) => (
            <option key={st} value={st}>
              {st}
            </option>
          ))}
        </select>

        <select
          value={assetFilter}
          onChange={(e) => setAssetFilter(e.target.value)}
          className="rounded-md border border-border bg-canvas px-3 py-1.5 font-mono-audit text-xs text-ink-primary"
        >
          <option value="">All Scoped Assets ({data.assets.length})</option>
          {data.assets.map((a) => (
            <option key={a.id} value={a.id}>
              {a.identifier} ({a.assetType})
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
            className="text-xs font-semibold text-brand hover:underline"
          >
            Reset Filters
          </button>
        )}
      </div>

      {kpis.totalFindings === 0 ? (
        <div className="rounded-lg border border-dashed border-border bg-surface p-12 text-center">
          <ShieldAlert className="mx-auto mb-2 h-8 w-8 text-ink-secondary" />
          <p className="text-sm font-semibold text-ink-primary">
            No findings match the active filter criteria.
          </p>
          {!isClientViewer && (
            <p className="mt-1 text-xs text-ink-secondary">
              Add a manual vulnerability or import an Nmap / Burp / OWASP ZAP scan to populate
              executive metrics.
            </p>
          )}
        </div>
      ) : (
        <>
          {/* KPI Summary Row */}
          <div className="kpi-grid grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
            {/* Risk Posture Gauge */}
            <div className="rounded-lg border border-border bg-surface p-4">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-ink-secondary">Overall Risk Posture</span>
                <span className="rounded bg-subtle px-2 py-0.5 font-mono-audit text-[10px] font-bold text-ink-primary">
                  {kpis.overallRiskLabel}
                </span>
              </div>
              <EChartBox option={riskGaugeOption} height={110} />
            </div>

            {/* 5-Level Severity Distribution */}
            <div className="flex flex-col justify-between rounded-lg border border-border bg-surface p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-ink-secondary">
                  Total Findings ({kpis.totalFindings})
                </span>
              </div>
              <div className="mt-3 grid grid-cols-5 gap-1.5 text-center">
                {[
                  { label: 'CRIT', count: kpis.severityCounts.CRITICAL, cls: 'bg-severity-criticalSolidBg text-severity-criticalSolidFg' },
                  { label: 'HIGH', count: kpis.severityCounts.HIGH, cls: 'bg-severity-highBg text-severity-highFg' },
                  { label: 'MED', count: kpis.severityCounts.MEDIUM, cls: 'bg-severity-mediumBg text-severity-mediumFg' },
                  { label: 'LOW', count: kpis.severityCounts.LOW, cls: 'bg-severity-lowBg text-severity-lowFg' },
                  { label: 'INFO', count: kpis.severityCounts.INFO, cls: 'bg-severity-infoBg text-severity-infoFg' },
                ].map((b) => (
                  <div key={b.label} className={`rounded-md py-2 ${b.cls}`}>
                    <div className="text-[9px] font-bold">{b.label}</div>
                    <div className="font-mono-audit text-lg font-extrabold">{b.count}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* CVSS Score Metrics */}
            <div className="flex flex-col justify-between rounded-lg border border-border bg-surface p-4">
              <span className="text-xs font-semibold text-ink-secondary">CVSS v3.1 Metrics</span>
              <div className="mt-2 grid grid-cols-2 gap-3">
                <div className="rounded-md bg-subtle/60 p-3">
                  <div className="text-[11px] text-ink-secondary">Highest CVSS</div>
                  <div className="font-mono-audit text-2xl font-extrabold text-severity-criticalFg">
                    {kpis.maxCvssScore.toFixed(1)}
                  </div>
                </div>
                <div className="rounded-md bg-subtle/60 p-3">
                  <div className="text-[11px] text-ink-secondary">Average CVSS</div>
                  <div className="font-mono-audit text-2xl font-extrabold text-brand">
                    {kpis.avgCvssScore.toFixed(1)}
                  </div>
                </div>
              </div>
            </div>

            {/* Remediation Progress */}
            <div className="flex flex-col justify-between rounded-lg border border-border bg-surface p-4">
              <span className="text-xs font-semibold text-ink-secondary">
                Remediation Progress
              </span>
              <div className="my-2">
                <div className="flex items-baseline justify-between">
                  <span className="font-mono-audit text-3xl font-extrabold text-lifecycle-resolvedFg">
                    {kpis.remediationProgress}%
                  </span>
                  <span className="text-[11px] text-ink-secondary">Resolved / Accepted</span>
                </div>
                <div className="mt-2 h-2.5 w-full overflow-hidden rounded-full bg-subtle">
                  <div
                    style={{ width: `${kpis.remediationProgress}%` }}
                    className="h-full rounded-full bg-lifecycle-resolvedFg"
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Apache ECharts Row */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <div className="chart-card rounded-lg border border-border bg-surface p-4">
              <h2 className="mb-2 font-display text-sm font-bold text-ink-primary">
                OWASP Top 10:2021 Distribution
              </h2>
              <EChartBox option={owaspChartOption} height={270} />
            </div>

            <div className="chart-card rounded-lg border border-border bg-surface p-4">
              <h2 className="mb-2 font-display text-sm font-bold text-ink-primary">
                Severity vs. Lifecycle Status (Open vs. Closed)
              </h2>
              <EChartBox option={sevStatusOption} height={270} />
            </div>
          </div>

          {/* Bottom Grid: Top Vulnerable Assets + Priority Findings Feed */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            {/* Top Vulnerable Assets */}
            <div className="rounded-lg border border-border bg-surface">
              <div className="flex items-center gap-2 border-b border-border px-4 py-3">
                <Server className="h-4 w-4 text-brand" />
                <h2 className="font-display text-sm font-bold text-ink-primary">
                  Top Vulnerable Assets
                </h2>
              </div>
              <table className="w-full text-start text-xs">
                <thead>
                  <tr className="border-b border-border bg-subtle/60 text-ink-secondary">
                    <th className="px-4 py-2.5 text-start font-semibold">Asset</th>
                    <th className="px-3 py-2.5 text-center font-semibold">Total</th>
                    <th className="px-3 py-2.5 text-center font-semibold">Crit/High</th>
                    <th className="px-3 py-2.5 text-end font-semibold">Max CVSS</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {data.topVulnerableAssets.map((a) => (
                    <tr key={a.assetId} className="hover:bg-subtle/30">
                      <td className="px-4 py-2.5">
                        <div className="font-mono-audit font-semibold text-ink-primary">
                          {a.identifier}
                        </div>
                        <div className="text-[10px] text-ink-secondary">{a.assetType}</div>
                      </td>
                      <td className="px-3 py-2.5 text-center font-mono-audit font-bold">
                        {a.total}
                      </td>
                      <td className="px-3 py-2.5 text-center font-mono-audit">
                        <span className="text-severity-criticalFg">{a.critical}C</span> /{' '}
                        <span className="text-severity-highFg">{a.high}H</span>
                      </td>
                      <td className="px-3 py-2.5 text-end font-mono-audit font-bold text-brand">
                        {a.maxCvss.toFixed(1)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Priority Critical & High Findings Feed */}
            <div className="rounded-lg border border-border bg-surface">
              <div className="flex items-center justify-between border-b border-border px-4 py-3">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-severity-criticalFg" />
                  <h2 className="font-display text-sm font-bold text-ink-primary">
                    Priority Critical &amp; High Findings
                  </h2>
                </div>
                <Link
                  href={`/assessments/${assessmentId}/findings`}
                  className="text-xs font-semibold text-brand hover:underline"
                >
                  View All &rarr;
                </Link>
              </div>
              <div className="divide-y divide-border">
                {data.priorityFindings.length === 0 ? (
                  <div className="p-6 text-center text-xs text-ink-secondary">
                    No Critical or High findings in this scope.
                  </div>
                ) : (
                  data.priorityFindings.map((f) => (
                    <Link
                      key={f.id}
                      href={`/assessments/${assessmentId}/findings/${f.id}`}
                      className="flex items-center justify-between gap-3 px-4 py-3 transition hover:bg-subtle/40"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="font-mono-audit text-xs font-bold text-brand">
                            {f.findingCode}
                          </span>
                          <span className="font-mono-audit text-[11px] text-ink-secondary">
                            {f.owaspCategory}
                          </span>
                        </div>
                        <div className="truncate text-xs font-semibold text-ink-primary">
                          {f.title}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        <LifecycleBadge status={f.status} />
                        <SeverityBadge severity={f.severity} score={f.finalScore} />
                      </div>
                    </Link>
                  ))
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
