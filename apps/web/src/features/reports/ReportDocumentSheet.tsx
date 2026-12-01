'use client';

import React, { useMemo, useState } from 'react';
import { Maximize2, Search, X } from 'lucide-react';
import type * as echarts from 'echarts';
import { EChartBox } from '@/components/charts/EChartBox';
import {
  ClassificationBadge,
  LifecycleBadge,
  SeverityBadge,
} from '@/components/ui/Badges';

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

  const severityBarOption = useMemo<echarts.EChartsOption>(
    () => ({
      grid: { left: 40, right: 16, top: 14, bottom: 28 },
      xAxis: { type: 'category', data: ['Critical', 'High', 'Medium', 'Low', 'Info'] },
      yAxis: { type: 'value', minInterval: 1 },
      series: [
        {
          type: 'bar',
          barWidth: 34,
          data: [
            { value: payload.summaryCounts.CRITICAL, itemStyle: { color: '#991B1B' } },
            { value: payload.summaryCounts.HIGH, itemStyle: { color: '#C2410C' } },
            { value: payload.summaryCounts.MEDIUM, itemStyle: { color: '#D97706' } },
            { value: payload.summaryCounts.LOW, itemStyle: { color: '#0369A1' } },
            { value: payload.summaryCounts.INFO, itemStyle: { color: '#64748B' } },
          ],
        },
      ],
    }),
    [payload.summaryCounts],
  );

  const showExecutive = viewMode === 'FULL' || viewMode === 'EXECUTIVE';
  const showTechnical = viewMode === 'FULL' || viewMode === 'TECHNICAL';

  return (
    <div
      data-report-title={payload.assessmentTitle}
      data-classification={payload.classification}
      className="report-sheet mx-auto max-w-[900px] space-y-8 rounded-xl border border-border bg-surface p-8 text-ink-primary shadow-sm"
    >
      {/* 1. COVER & DOCUMENT CONTROL */}
      <section className="report-cover space-y-6 border-b-2 border-brand pb-8">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span className="font-mono-audit text-xs font-bold uppercase tracking-widest text-brand">
            VULNOPS AUDIT · OFFICIAL SECURITY REPORT
          </span>
          <ClassificationBadge level={payload.classification} />
        </div>

        <div>
          <p className="text-xs font-semibold uppercase tracking-wide text-ink-secondary">
            {viewMode === 'EXECUTIVE'
              ? 'Executive Summary Report'
              : viewMode === 'TECHNICAL'
                ? 'Technical Findings Report'
                : 'Executive & Technical Vulnerability Assessment Report'}
          </p>
          <h1 className="mt-2 font-display text-3xl font-extrabold leading-tight text-ink-primary">
            {payload.assessmentTitle}
          </h1>
          <p className="mt-2 text-base font-semibold text-brand">
            Prepared for: {payload.organizationName}
          </p>
        </div>

        <div className="grid grid-cols-2 gap-3 rounded-lg border border-border bg-canvas/70 p-4 text-xs md:grid-cols-4">
          <div>
            <div className="text-[10px] font-semibold uppercase text-ink-secondary">Version</div>
            <div className="mt-0.5 font-mono-audit font-bold">{payload.versionLabel}</div>
          </div>
          <div>
            <div className="text-[10px] font-semibold uppercase text-ink-secondary">Methodology</div>
            <div className="mt-0.5 font-mono-audit font-bold">{payload.methodology}</div>
          </div>
          <div>
            <div className="text-[10px] font-semibold uppercase text-ink-secondary">Period</div>
            <div className="mt-0.5 font-mono-audit">
              {payload.startDate.slice(0, 10)}
              {payload.endDate ? ` → ${payload.endDate.slice(0, 10)}` : ''}
            </div>
          </div>
          <div>
            <div className="text-[10px] font-semibold uppercase text-ink-secondary">Generated</div>
            <div className="mt-0.5 font-mono-audit">{payload.generatedAt.slice(0, 10)}</div>
          </div>
          <div className="col-span-2 border-t border-border pt-2.5 md:col-span-4">
            <span className="font-semibold text-ink-secondary">Assessment Team: </span>
            <span>
              {payload.team.map((m) => `${m.name} (${m.role})`).join(' · ') || 'AppSec Audit Team'}
            </span>
          </div>
        </div>
      </section>

      {/* 2. EXECUTIVE SUMMARY & REMEDIATION ROADMAP */}
      {showExecutive && (
        <section className="space-y-6">
          <div>
            <h2 className="border-b border-border pb-2 font-display text-lg font-bold text-brand">
              1. Executive Summary
            </h2>
            <p className="mt-3 whitespace-pre-wrap text-sm leading-relaxed text-ink-primary">
              {payload.executiveSummary}
            </p>
          </div>

          <div className="kpi-grid grid grid-cols-2 gap-3 md:grid-cols-5">
            {[
              { label: 'Critical', val: payload.summaryCounts.CRITICAL, cls: 'bg-severity-criticalSolidBg text-severity-criticalSolidFg' },
              { label: 'High', val: payload.summaryCounts.HIGH, cls: 'bg-severity-highBg text-severity-highFg' },
              { label: 'Medium', val: payload.summaryCounts.MEDIUM, cls: 'bg-severity-mediumBg text-severity-mediumFg' },
              { label: 'Low', val: payload.summaryCounts.LOW, cls: 'bg-severity-lowBg text-severity-lowFg' },
              { label: 'Info', val: payload.summaryCounts.INFO, cls: 'bg-severity-infoBg text-severity-infoFg' },
            ].map((k) => (
              <div key={k.label} className={`rounded-lg p-3 text-center ${k.cls}`}>
                <div className="text-[10px] font-bold uppercase">{k.label}</div>
                <div className="font-mono-audit text-2xl font-extrabold">{k.val}</div>
              </div>
            ))}
          </div>

          <div className="chart-card rounded-lg border border-border bg-canvas/50 p-4">
            <div className="mb-1 text-xs font-bold text-ink-primary">
              Severity Distribution Overview (Print-Safe Vector Chart)
            </div>
            <EChartBox option={severityBarOption} height={190} printSafe />
          </div>

          {/* Remediation Roadmap */}
          <div className="space-y-3">
            <h2 className="border-b border-border pb-2 font-display text-lg font-bold text-brand">
              2. Prioritized Remediation Roadmap
            </h2>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {[
                {
                  title: 'Immediate (24–72 Hours)',
                  border: 'border-s-4 border-s-[#991B1B]',
                  list: immediate,
                },
                {
                  title: 'Short-Term (1–4 Weeks)',
                  border: 'border-s-4 border-s-[#D97706]',
                  list: shortTerm,
                },
                {
                  title: 'Long-Term Hardening',
                  border: 'border-s-4 border-s-[#0369A1]',
                  list: longTerm,
                },
              ].map((bucket) => (
                <div
                  key={bucket.title}
                  className={`rounded-md border border-border bg-canvas/50 p-3.5 ${bucket.border}`}
                >
                  <div className="text-xs font-bold text-ink-primary">{bucket.title}</div>
                  {bucket.list.length === 0 ? (
                    <p className="mt-1.5 text-xs text-ink-secondary">No items in this horizon.</p>
                  ) : (
                    <ul className="mt-2 space-y-1 text-xs">
                      {bucket.list.map((f) => (
                        <li key={f.findingCode}>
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
              ))}
            </div>
          </div>

          {/* Findings Summary Table */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2">
              <h2 className="font-display text-lg font-bold text-brand">
                3. Findings Summary Table ({visibleFindings.length})
              </h2>
              <div className="no-print relative w-64">
                <Search className="pointer-events-none absolute start-2.5 top-2 h-3.5 w-3.5 text-ink-secondary" />
                <input
                  type="text"
                  value={tableSearch}
                  onChange={(e) => setTableSearch(e.target.value)}
                  placeholder="Quick filter table..."
                  className="w-full rounded border border-border bg-canvas py-1 pe-2.5 ps-8 text-xs text-ink-primary"
                />
              </div>
            </div>

            <div className="overflow-x-auto rounded-lg border border-border">
              <table className="w-full border-collapse text-start text-xs">
                <thead>
                  <tr className="bg-brand text-white">
                    <th className="px-3 py-2 text-start font-semibold">Code</th>
                    <th className="px-3 py-2 text-start font-semibold">Finding Title</th>
                    <th className="px-3 py-2 text-start font-semibold">OWASP</th>
                    <th className="px-3 py-2 text-start font-semibold">CVSS</th>
                    <th className="px-3 py-2 text-start font-semibold">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {visibleFindings.map((f) => (
                    <tr key={f.findingCode} className="hover:bg-subtle/40">
                      <td className="px-3 py-2 font-mono-audit font-bold text-brand">
                        <a href={`#finding-${f.findingCode}`} className="hover:underline">
                          {f.findingCode}
                        </a>
                      </td>
                      <td className="px-3 py-2 font-semibold text-ink-primary">{f.title}</td>
                      <td className="px-3 py-2 font-mono-audit text-ink-secondary">
                        {f.owaspCategory}
                      </td>
                      <td className="px-3 py-2">
                        <SeverityBadge severity={f.severity} score={f.finalScore} />
                      </td>
                      <td className="px-3 py-2">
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

      {/* 3. TECHNICAL FINDINGS BREAKDOWN */}
      {showTechnical && (
        <section className="space-y-5">
          <h2 className="border-b border-border pb-2 font-display text-lg font-bold text-brand">
            4. Technical Findings Breakdown
          </h2>

          {visibleFindings.map((f) => (
            <article
              key={f.findingCode}
              id={`finding-${f.findingCode}`}
              className="finding-card space-y-3.5 rounded-lg border border-border border-s-4 border-s-brand bg-surface p-5"
            >
              <div className="flex flex-wrap items-start justify-between gap-2 border-b border-border pb-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2 font-mono-audit text-xs text-ink-secondary">
                    <span className="font-bold text-brand">{f.findingCode}</span>
                    <span>· {f.owaspCategory}</span>
                    {f.cweId && <span>· {f.cweId}</span>}
                  </div>
                  <h3 className="mt-1 font-display text-base font-bold text-ink-primary">
                    {f.title}
                  </h3>
                </div>
                <div className="flex items-center gap-2">
                  <LifecycleBadge status={f.status} />
                  <SeverityBadge severity={f.severity} score={f.finalScore} />
                </div>
              </div>

              <div className="rounded bg-subtle/70 px-3 py-1.5 font-mono-audit text-xs text-ink-primary">
                {f.cvssVector}
              </div>

              {f.affectedAssets.length > 0 && (
                <div className="text-xs">
                  <strong className="text-brand">Affected Assets:</strong>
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
                <div className="font-bold text-brand">Technical Description</div>
                <p className="whitespace-pre-wrap text-ink-primary">{f.description}</p>
              </div>

              <div className="space-y-1 text-xs leading-relaxed">
                <div className="font-bold text-brand">Business Impact</div>
                <p className="whitespace-pre-wrap text-ink-primary">{f.businessImpact}</p>
              </div>

              {includeRawPoc && f.evidences.length > 0 && (
                <div className="space-y-2.5 pt-1">
                  <div className="text-xs font-bold text-brand">Proof of Concept &amp; Evidence</div>
                  {f.evidences.map((ev, idx) => (
                    <div
                      key={idx}
                      className="evidence-block rounded-md border border-border bg-canvas/70 p-3"
                    >
                      <div className="mb-1.5 flex items-center justify-between text-[11px] font-semibold text-ink-secondary">
                        <span>
                          #{idx + 1} · {ev.caption || ev.type}
                        </span>
                        <div className="flex items-center gap-2">
                          {ev.isRedacted && (
                            <span className="rounded bg-doc-tlpAmberBg px-1.5 py-0.5 text-[10px] text-doc-tlpAmberFg">
                              True Redacted
                            </span>
                          )}
                          {ev.exifStripped && (
                            <span className="rounded bg-lifecycle-resolvedBg px-1.5 py-0.5 text-[10px] text-lifecycle-resolvedFg">
                              ✓ EXIF Stripped
                            </span>
                          )}
                        </div>
                      </div>

                      {ev.type === 'SCREENSHOT' && ev.dataUri ? (
                        <div className="relative inline-block">
                          <img
                            src={ev.dataUri}
                            alt={ev.caption || 'Evidence screenshot'}
                            className="max-h-72 rounded border border-border object-contain"
                          />
                          <button
                            type="button"
                            onClick={() =>
                              setLightboxImg({
                                src: ev.dataUri!,
                                caption: ev.caption || 'Evidence Screenshot',
                              })
                            }
                            className="no-print absolute bottom-2 end-2 inline-flex items-center gap-1 rounded bg-black/70 px-2 py-1 text-[10px] font-semibold text-white hover:bg-black"
                          >
                            <Maximize2 className="h-3 w-3" /> Zoom
                          </button>
                        </div>
                      ) : (
                        <pre className="overflow-x-auto whitespace-pre-wrap rounded bg-surface p-2.5 font-mono-audit text-[11px] text-ink-primary">
                          {ev.contentText}
                        </pre>
                      )}
                    </div>
                  ))}
                </div>
              )}

              <div className="border-t border-dashed border-border pt-3 text-xs leading-relaxed">
                <div className="font-bold text-lifecycle-resolvedFg">Recommended Remediation</div>
                <p className="mt-1 whitespace-pre-wrap text-ink-primary">{f.remediation}</p>
              </div>
            </article>
          ))}
        </section>
      )}

      {/* 4. TECHNICAL APPENDIX */}
      <section className="space-y-3 border-t border-border pt-6 text-xs">
        <h2 className="font-display text-base font-bold text-brand">
          5. Technical Appendix — Scope &amp; CVSS v3.1 Rating Reference
        </h2>
        <p className="text-ink-primary">
          <strong>Assessment Scope:</strong> {payload.scopeSummary}
        </p>
        <div className="flex flex-wrap gap-2 pt-1 font-mono-audit text-[11px]">
          <span className="rounded bg-severity-criticalSolidBg px-2 py-0.5 text-severity-criticalSolidFg">
            9.0–10.0 Critical
          </span>
          <span className="rounded bg-severity-highBg px-2 py-0.5 text-severity-highFg">
            7.0–8.9 High
          </span>
          <span className="rounded bg-severity-mediumBg px-2 py-0.5 text-severity-mediumFg">
            4.0–6.9 Medium
          </span>
          <span className="rounded bg-severity-lowBg px-2 py-0.5 text-severity-lowFg">
            0.1–3.9 Low
          </span>
          <span className="rounded bg-severity-infoBg px-2 py-0.5 text-severity-infoFg">
            0.0 Info
          </span>
        </div>
      </section>

      {/* Lightbox Modal (Web Only) */}
      {lightboxImg && (
        <div
          onClick={() => setLightboxImg(null)}
          className="no-print fixed inset-0 z-50 flex items-center justify-center bg-black/80 p-6"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="max-h-[90vh] max-w-4xl overflow-hidden rounded-xl bg-surface p-4 shadow-2xl"
          >
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-semibold text-ink-primary">{lightboxImg.caption}</span>
              <button
                type="button"
                onClick={() => setLightboxImg(null)}
                className="rounded p-1 text-ink-secondary hover:bg-subtle"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <img
              src={lightboxImg.src}
              alt={lightboxImg.caption}
              className="max-h-[80vh] w-auto rounded object-contain"
            />
          </div>
        </div>
      )}
    </div>
  );
}
