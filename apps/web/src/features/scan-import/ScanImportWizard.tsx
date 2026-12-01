'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  FileCode,
  FileJson,
  Radar,
  ShieldCheck,
  Upload,
  XCircle,
} from 'lucide-react';
import { ScanSourceTool, Severity, StagingTriageStatus } from '@vulnops/shared-types';
import { SeverityBadge } from '@/components/ui/Badges';
import { apiFetch } from '@/lib/api-client';

interface StagingItem {
  id: string;
  title: string;
  owaspCategory: string | null;
  cweId: string | null;
  cvssVector: string | null;
  estimatedSeverity: Severity;
  affectedAssetRef: string | null;
  affectedEndpoint: string | null;
  triageStatus: StagingTriageStatus;
  matchedFinding?: {
    id: string;
    findingCode: string;
    title: string;
    severity: Severity;
  } | null;
}

interface ScanImportRecord {
  id: string;
  sourceTool: ScanSourceTool;
  originalFilename: string;
  status: string;
  parsedCount: number;
  createdAt: string;
  discoveredAssetsCount?: number;
  stagingItems?: StagingItem[];
  _count?: { stagingItems: number; findings: number };
}

const TOOL_CARDS: Array<{
  tool: ScanSourceTool;
  name: string;
  accept: string;
  formats: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    tool: ScanSourceTool.NMAP,
    name: 'Nmap XML',
    accept: '.xml',
    formats: 'XML (-oX)',
    desc: 'Discovers hosts, open ports, services, and NSE script observations (e.g., ssl-enum-ciphers).',
    icon: Radar,
  },
  {
    tool: ScanSourceTool.BURP,
    name: 'Burp Suite XML',
    accept: '.xml',
    formats: 'XML Export',
    desc: 'Imports web issues, CWE mappings, and captured HTTP Request/Response PoCs with auto-redaction.',
    icon: FileCode,
  },
  {
    tool: ScanSourceTool.OWASP_ZAP,
    name: 'OWASP ZAP',
    accept: '.json,.xml',
    formats: 'JSON / XML',
    desc: 'Normalizes ZAP alerts, risk levels, CWE IDs, and affected URLs into OWASP Top 10:2021.',
    icon: FileJson,
  },
];

function TriageBadge({
  status,
  matchedCode,
}: {
  status: StagingTriageStatus;
  matchedCode?: string;
}) {
  if (status === StagingTriageStatus.NEW) {
    return (
      <span className="inline-flex items-center gap-1 rounded bg-lifecycle-remediationBg px-2 py-0.5 text-[11px] font-semibold text-lifecycle-remediationFg">
        NEW
      </span>
    );
  }
  if (status === StagingTriageStatus.DUPLICATE) {
    return (
      <span className="inline-flex items-center gap-1 rounded bg-doc-tlpAmberBg px-2 py-0.5 text-[11px] font-semibold text-doc-tlpAmberFg">
        <AlertTriangle className="h-3 w-3" />
        DUPLICATE {matchedCode ? `(${matchedCode})` : ''}
      </span>
    );
  }
  if (status === StagingTriageStatus.FALSE_POSITIVE) {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-dashed border-lifecycle-draftBorder bg-lifecycle-draftBg px-2 py-0.5 text-[11px] font-semibold text-lifecycle-draftFg">
        <XCircle className="h-3 w-3" />
        FALSE POSITIVE
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded bg-lifecycle-resolvedBg px-2 py-0.5 text-[11px] font-semibold text-lifecycle-resolvedFg">
      <CheckCircle2 className="h-3 w-3" />
      IMPORTED
    </span>
  );
}

export function ScanImportWizard({ assessmentId }: { assessmentId: string }) {
  const [step, setStep] = useState<1 | 2>(1);
  const [selectedTool, setSelectedTool] = useState<ScanSourceTool>(ScanSourceTool.BURP);
  const [uploading, setUploading] = useState(false);
  const [committing, setCommitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const [history, setHistory] = useState<ScanImportRecord[]>([]);
  const [activeImport, setActiveImport] = useState<ScanImportRecord | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());

  async function loadHistory() {
    apiFetch<ScanImportRecord[]>(`/assessments/${assessmentId}/imports`)
      .then(setHistory)
      .catch(() => {});
  }

  useEffect(() => {
    loadHistory();
  }, [assessmentId]);

  function openStagingRecord(record: ScanImportRecord) {
    setActiveImport(record);
    const defaultSelected = new Set(
      (record.stagingItems ?? [])
        .filter((item) => item.triageStatus === StagingTriageStatus.NEW)
        .map((item) => item.id),
    );
    setSelectedIds(defaultSelected);
    setStep(2);
  }

  async function handleInspectHistory(importId: string) {
    setError(null);
    setSuccessMsg(null);
    try {
      const full = await apiFetch<ScanImportRecord>(
        `/assessments/${assessmentId}/imports/${importId}/staging`,
      );
      openStagingRecord(full);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load staging table');
    }
  }

  async function handleFileUpload(file: File) {
    setError(null);
    setSuccessMsg(null);
    setUploading(true);
    try {
      const formData = new FormData();
      formData.append('sourceTool', selectedTool);
      formData.append('file', file);

      const staged = await apiFetch<ScanImportRecord>(
        `/assessments/${assessmentId}/imports/upload`,
        {
          method: 'POST',
          body: formData,
        },
      );
      loadHistory();
      openStagingRecord(staged);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan upload failed');
    } finally {
      setUploading(false);
    }
  }

  async function handleToggleFalsePositive(item: StagingItem) {
    if (!activeImport || item.triageStatus === StagingTriageStatus.IMPORTED) return;
    const nextStatus =
      item.triageStatus === StagingTriageStatus.FALSE_POSITIVE
        ? StagingTriageStatus.NEW
        : StagingTriageStatus.FALSE_POSITIVE;

    try {
      await apiFetch(
        `/assessments/${assessmentId}/imports/${activeImport.id}/staging/${item.id}`,
        {
          method: 'PATCH',
          body: JSON.stringify({ triageStatus: nextStatus }),
        },
      );

      setActiveImport((prev) =>
        prev
          ? {
              ...prev,
              stagingItems: (prev.stagingItems ?? []).map((row) =>
                row.id === item.id ? { ...row, triageStatus: nextStatus } : row,
              ),
            }
          : null,
      );

      setSelectedIds((prev) => {
        const next = new Set(prev);
        if (nextStatus === StagingTriageStatus.FALSE_POSITIVE) {
          next.delete(item.id);
        } else {
          next.add(item.id);
        }
        return next;
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update triage status');
    }
  }

  async function handleCommit() {
    if (!activeImport || selectedIds.size === 0) return;
    setError(null);
    setCommitting(true);
    try {
      const res = await apiFetch<{ committedCount: number; findings: Array<{ findingCode: string }> }>(
        `/assessments/${assessmentId}/imports/${activeImport.id}/commit`,
        {
          method: 'POST',
          body: JSON.stringify({ selectedItemIds: [...selectedIds] }),
        },
      );
      setSuccessMsg(
        `Successfully imported ${res.committedCount} finding(s): ${res.findings
          .map((f) => f.findingCode)
          .join(', ')}`,
      );
      await handleInspectHistory(activeImport.id);
      loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Commit failed');
    } finally {
      setCommitting(false);
    }
  }

  const stagingItems = activeImport?.stagingItems ?? [];
  const activeToolMeta = TOOL_CARDS.find((c) => c.tool === selectedTool)!;

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      {/* Header & Stepper */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-border pb-4">
        <div>
          <p className="font-mono-audit text-xs font-semibold uppercase tracking-wider text-brand">
            Multi-Tool Normalization &amp; Deduplication
          </p>
          <h1 className="font-display text-2xl font-bold text-ink-primary">
            2-Step Scan Import Wizard
          </h1>
        </div>

        <div className="flex items-center gap-2 text-xs font-semibold">
          <button
            type="button"
            onClick={() => setStep(1)}
            className={`rounded-md px-3 py-1.5 ${
              step === 1
                ? 'bg-brand text-white'
                : 'border border-border bg-surface text-ink-secondary hover:text-ink-primary'
            }`}
          >
            1. Select Tool &amp; Upload
          </button>
          <ArrowRight className="h-4 w-4 text-ink-secondary rtl:rotate-180" />
          <button
            type="button"
            disabled={!activeImport}
            onClick={() => activeImport && setStep(2)}
            className={`rounded-md px-3 py-1.5 disabled:opacity-50 ${
              step === 2
                ? 'bg-brand text-white'
                : 'border border-border bg-surface text-ink-secondary hover:text-ink-primary'
            }`}
          >
            2. Staging Triage ({stagingItems.length})
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-severity-criticalFg/30 bg-severity-criticalBg px-4 py-2.5 text-xs font-medium text-severity-criticalFg">
          {error}
        </div>
      )}

      {successMsg && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-lifecycle-resolvedFg/30 bg-lifecycle-resolvedBg px-4 py-2.5 text-xs font-semibold text-lifecycle-resolvedFg">
          <span>{successMsg}</span>
          <Link
            href={`/assessments/${assessmentId}/findings`}
            className="underline hover:opacity-80"
          >
            Open Findings Register &rarr;
          </Link>
        </div>
      )}

      {step === 1 ? (
        <div className="space-y-6">
          {/* Scanner Selector Cards */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {TOOL_CARDS.map((card) => {
              const Icon = card.icon;
              const selected = selectedTool === card.tool;
              return (
                <button
                  key={card.tool}
                  type="button"
                  onClick={() => setSelectedTool(card.tool)}
                  className={`flex flex-col rounded-lg border p-4 text-start transition ${
                    selected
                      ? 'border-brand bg-brand-soft/60 ring-1 ring-brand'
                      : 'border-border bg-surface hover:border-brand/50'
                  }`}
                >
                  <div className="mb-2 flex items-center justify-between">
                    <Icon className="h-5 w-5 text-brand" />
                    <span className="rounded bg-subtle px-2 py-0.5 font-mono-audit text-[10px] font-bold text-ink-secondary">
                      {card.formats}
                    </span>
                  </div>
                  <div className="font-display text-sm font-bold text-ink-primary">
                    {card.name}
                  </div>
                  <p className="mt-1 text-xs text-ink-secondary">{card.desc}</p>
                </button>
              );
            })}
          </div>

          {/* Hardened Upload Zone */}
          <div className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-border bg-surface p-8 text-center">
            <Upload className="mb-2.5 h-8 w-8 text-brand" />
            <h2 className="font-display text-base font-bold text-ink-primary">
              Upload {activeToolMeta.name} Report ({activeToolMeta.formats})
            </h2>
            <p className="mt-1 max-w-lg text-xs text-ink-secondary">
              Parsed items land in a Staging Review table first so you can filter duplicates and
              false positives before promoting findings to your report.
            </p>

            <label className="mt-4 cursor-pointer rounded-md bg-brand px-4 py-2 text-xs font-semibold text-white transition hover:bg-brand-hover">
              {uploading ? 'Parsing & Deduplicating...' : `Select ${activeToolMeta.accept} File`}
              <input
                type="file"
                accept={activeToolMeta.accept}
                disabled={uploading}
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) handleFileUpload(file);
                  e.target.value = '';
                }}
              />
            </label>

            <div className="mt-4 inline-flex items-center gap-1.5 rounded-full bg-subtle px-3 py-1 text-[11px] font-medium text-ink-secondary">
              <ShieldCheck className="h-3.5 w-3.5 text-lifecycle-resolvedFg" />
              XXE (CWE-611) &amp; XML Bomb Protected · SHA-256 Deduplicated · Auto-Redacted HTTP PoCs
            </div>
          </div>

          {/* Import History */}
          {history.length > 0 && (
            <div className="rounded-lg border border-border bg-surface">
              <div className="border-b border-border px-4 py-3 text-xs font-bold text-ink-primary">
                Recent Scan Imports
              </div>
              <div className="divide-y divide-border">
                {history.map((h) => (
                  <div
                    key={h.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
                  >
                    <div>
                      <span className="me-2 rounded bg-brand-soft px-2 py-0.5 font-mono-audit text-[10px] font-bold text-brand">
                        {h.sourceTool}
                      </span>
                      <span className="font-mono-audit font-semibold text-ink-primary">
                        {h.originalFilename}
                      </span>
                      <span className="ms-2 text-ink-secondary">
                        ({h.parsedCount} staged · {h.status})
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleInspectHistory(h.id)}
                      className="rounded border border-border bg-canvas px-3 py-1 font-semibold text-brand hover:border-brand"
                    >
                      Review Staging &rarr;
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        /* STEP 2: STAGING TRIAGE TABLE */
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-surface p-4">
            <div className="text-xs">
              <span className="rounded bg-brand-soft px-2 py-0.5 font-mono-audit font-bold text-brand">
                {activeImport?.sourceTool}
              </span>{' '}
              <strong className="font-mono-audit text-ink-primary">
                {activeImport?.originalFilename}
              </strong>
              <span className="ms-2 text-ink-secondary">
                · {stagingItems.length} parsed findings
                {activeImport?.discoveredAssetsCount
                  ? ` · +${activeImport.discoveredAssetsCount} new asset(s) discovered`
                  : ''}
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() =>
                  setSelectedIds(
                    new Set(
                      stagingItems
                        .filter((i) => i.triageStatus === StagingTriageStatus.NEW)
                        .map((i) => i.id),
                    ),
                  )
                }
                className="rounded border border-border bg-canvas px-3 py-1.5 text-xs font-semibold text-ink-primary hover:border-brand"
              >
                Select All New
              </button>
              <button
                type="button"
                disabled={committing || selectedIds.size === 0}
                onClick={handleCommit}
                className="rounded-md bg-brand px-4 py-1.5 text-xs font-semibold text-white transition hover:bg-brand-hover disabled:opacity-50"
              >
                {committing
                  ? 'Committing...'
                  : `Commit Selected Findings (${selectedIds.size})`}
              </button>
            </div>
          </div>

          <div className="overflow-x-auto rounded-lg border border-border bg-surface">
            <table className="w-full border-collapse text-start text-xs">
              <thead>
                <tr className="border-b border-border bg-subtle/70 text-ink-secondary">
                  <th className="w-10 px-3 py-3 text-center">Pick</th>
                  <th className="px-3 py-3 text-start font-semibold">Triage Status</th>
                  <th className="px-3 py-3 text-start font-semibold">Finding &amp; Endpoint</th>
                  <th className="px-3 py-3 text-start font-semibold">OWASP / CWE</th>
                  <th className="px-3 py-3 text-start font-semibold">Est. Severity</th>
                  <th className="px-3 py-3 text-start font-semibold">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {stagingItems.map((item) => {
                  const isImported = item.triageStatus === StagingTriageStatus.IMPORTED;
                  const isFP = item.triageStatus === StagingTriageStatus.FALSE_POSITIVE;
                  const checked = selectedIds.has(item.id);
                  return (
                    <tr
                      key={item.id}
                      className={`${isFP ? 'opacity-60' : ''} transition hover:bg-subtle/30`}
                    >
                      <td className="px-3 py-3 text-center">
                        <input
                          type="checkbox"
                          disabled={isImported}
                          checked={checked}
                          onChange={() => {
                            setSelectedIds((prev) => {
                              const next = new Set(prev);
                              if (next.has(item.id)) next.delete(item.id);
                              else next.add(item.id);
                              return next;
                            });
                          }}
                        />
                      </td>
                      <td className="px-3 py-3">
                        <TriageBadge
                          status={item.triageStatus}
                          matchedCode={item.matchedFinding?.findingCode}
                        />
                      </td>
                      <td className="px-3 py-3">
                        <div
                          className={`font-semibold text-ink-primary ${
                            isFP ? 'line-through' : ''
                          }`}
                        >
                          {item.title}
                        </div>
                        <div className="mt-0.5 font-mono-audit text-[11px] text-ink-secondary">
                          {item.affectedEndpoint}
                        </div>
                      </td>
                      <td className="px-3 py-3 font-mono-audit text-ink-secondary">
                        {item.owaspCategory ?? 'A05:2021'}
                        {item.cweId ? ` · ${item.cweId}` : ''}
                      </td>
                      <td className="px-3 py-3">
                        <SeverityBadge severity={item.estimatedSeverity} />
                      </td>
                      <td className="px-3 py-3">
                        {!isImported && (
                          <button
                            type="button"
                            onClick={() => handleToggleFalsePositive(item)}
                            className="rounded border border-border bg-canvas px-2.5 py-1 text-[11px] font-medium text-ink-secondary hover:border-brand hover:text-ink-primary"
                          >
                            {isFP ? 'Restore as New' : 'Mark False Positive'}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
