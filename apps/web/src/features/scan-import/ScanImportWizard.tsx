'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  CloudUpload,
  Eye,
  Flame,
  Lock,
  XCircle,
  Zap,
} from 'lucide-react';
import { ScanSourceTool, Severity, StagingTriageStatus } from '@vulnops/shared-types';
import { SeverityBadge } from '@/components/ui/Badges';
import { apiFetch } from '@/lib/api-client';
import { useAppLocale } from '@/lib/intl-provider';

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
  descAr: string;
  descEn: string;
  badgeGradient: string;
  iconColor: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    tool: ScanSourceTool.OWASP_ZAP,
    name: 'OWASP ZAP',
    accept: '.json,.xml',
    formats: 'JSON / XML',
    descAr: 'توحيد تنبيهات ZAP ودرجات الخطورة ومعرفات CWE وتصنيف OWASP Top 10:2021',
    descEn: 'Normalizes ZAP alerts, risk ratings, CWE IDs, and affected URLs into OWASP Top 10:2021.',
    badgeGradient: 'from-[#1E3A8A] via-[#2563EB] to-[#38BDF8]',
    iconColor: 'text-white',
    icon: Zap,
  },
  {
    tool: ScanSourceTool.BURP,
    name: 'Burp Suite XML',
    accept: '.xml',
    formats: 'XML Export',
    descAr: 'استيراد ثغرات الويب ومعرفات CWE وطلبات HTTP مع إخفاء الأسرار تلقائياً',
    descEn: 'Imports web issues, CWE mappings, and HTTP Request/Response PoCs with auto-redaction.',
    badgeGradient: 'from-[#312E81] via-[#6D28D9] to-[#EA580C]',
    iconColor: 'text-amber-200',
    icon: Flame,
  },
  {
    tool: ScanSourceTool.NMAP,
    name: 'Nmap XML',
    accept: '.xml',
    formats: 'XML (-oX)',
    descAr: 'اكتشاف الخوادم والمنافذ المفتوحة والخدمات ومخرجات سكريبتات NSE الأمنية',
    descEn: 'Discovers hosts, open ports, services, and NSE script observations (e.g., ssl-enum-ciphers).',
    badgeGradient: 'from-[#083344] via-[#0E7490] to-[#22D3EE]',
    iconColor: 'text-cyan-100',
    icon: Eye,
  },
];

function TriageBadge({
  status,
  matchedCode,
  isAr,
}: {
  status: StagingTriageStatus;
  matchedCode?: string;
  isAr: boolean;
}) {
  if (status === StagingTriageStatus.NEW) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-lifecycle-remediationBg px-2.5 py-0.5 text-[11px] font-bold text-lifecycle-remediationFg">
        {isAr ? 'NEW · جديد' : 'NEW'}
      </span>
    );
  }
  if (status === StagingTriageStatus.DUPLICATE) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-doc-tlpAmberBg px-2.5 py-0.5 text-[11px] font-bold text-doc-tlpAmberFg">
        <AlertTriangle className="h-3 w-3" />
        DUPLICATE {matchedCode ? `(${matchedCode})` : ''}
      </span>
    );
  }
  if (status === StagingTriageStatus.FALSE_POSITIVE) {
    return (
      <span className="inline-flex items-center gap-1 rounded-full border border-dashed border-lifecycle-draftBorder bg-lifecycle-draftBg px-2.5 py-0.5 text-[11px] font-bold text-lifecycle-draftFg">
        <XCircle className="h-3 w-3" />
        FALSE POSITIVE
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-lifecycle-resolvedBg px-2.5 py-0.5 text-[11px] font-bold text-lifecycle-resolvedFg">
      <CheckCircle2 className="h-3 w-3" />
      {isAr ? 'IMPORTED · مستورد' : 'IMPORTED'}
    </span>
  );
}

export function ScanImportWizard({ assessmentId }: { assessmentId: string }) {
  const { locale } = useAppLocale();
  const isAr = locale === 'ar';

  const [step, setStep] = useState<1 | 2>(1);
  const [selectedTool, setSelectedTool] = useState<ScanSourceTool>(ScanSourceTool.BURP);
  const [uploading, setUploading] = useState(false);
  const [committing, setCommitting] = useState(false);
  const [dragActive, setDragActive] = useState(false);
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
      const res = await apiFetch<{
        committedCount: number;
        findings: Array<{ findingCode: string }>;
      }>(`/assessments/${assessmentId}/imports/${activeImport.id}/commit`, {
        method: 'POST',
        body: JSON.stringify({ selectedItemIds: [...selectedIds] }),
      });
      const codes = res.findings.map((f) => f.findingCode).join(', ');
      setSuccessMsg(
        isAr
          ? `تم استيراد ${res.committedCount} ثغرة بنجاح: ${codes}`
          : `Successfully imported ${res.committedCount} finding(s): ${codes}`,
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
      {/* Centered Header */}
      <div className="flex flex-col items-center space-y-2 text-center">
        <span className="inline-flex items-center rounded-full border border-border bg-surface px-3 py-1 font-mono-audit text-[10px] font-bold uppercase tracking-widest text-ink-secondary shadow-xs">
          MULTI-TOOL NORMALIZATION &amp; DEDUPLICATION
        </span>
        <h1 className="font-display text-2xl font-extrabold tracking-tight text-ink-primary sm:text-3xl">
          {isAr
            ? 'استيراد الفحوصات · 2-Step Scan Import Wizard'
            : '2-Step Scan Import Wizard'}
        </h1>
      </div>

      {/* Glowing 2-Step Pill Stepper */}
      <div className="flex flex-wrap items-center justify-center gap-3 sm:gap-5">
        <button
          type="button"
          onClick={() => setStep(1)}
          className={`flex items-center gap-3 rounded-full px-5 py-2.5 text-start transition ${
            step === 1
              ? 'bg-gradient-to-r from-[#0B172B] via-[#0F2C44] to-[#0E5E6F] text-white shadow-cyber-glow ring-1 ring-cyan-400/50'
              : 'border border-border bg-surface text-ink-secondary hover:border-brand/50 hover:text-ink-primary'
          }`}
        >
          <span
            className={`font-mono-audit text-lg font-extrabold ${
              step === 1 ? 'text-cyan-300' : 'text-ink-secondary'
            }`}
          >
            1.
          </span>
          <div className="leading-tight">
            <div className="text-xs font-bold">
              {isAr ? 'اختيار الأداة والرفع' : 'Select Tool & Upload'}
            </div>
            <div
              className={`text-[10px] ${
                step === 1 ? 'text-cyan-100/80' : 'text-ink-secondary'
              }`}
            >
              {isAr ? '(Select Tool & Upload)' : 'Nmap · Burp · OWASP ZAP'}
            </div>
          </div>
        </button>

        <div className="hidden h-px w-20 bg-border sm:block" />

        <button
          type="button"
          disabled={!activeImport}
          onClick={() => activeImport && setStep(2)}
          className={`flex items-center gap-3 rounded-full px-5 py-2.5 text-start transition disabled:cursor-not-allowed disabled:opacity-55 ${
            step === 2
              ? 'bg-gradient-to-r from-[#0B172B] via-[#0F2C44] to-[#0E5E6F] text-white shadow-cyber-glow ring-1 ring-cyan-400/50'
              : 'border border-border bg-surface text-ink-secondary hover:border-brand/50 hover:text-ink-primary'
          }`}
        >
          <span
            className={`font-mono-audit text-lg font-extrabold ${
              step === 2 ? 'text-cyan-300' : 'text-ink-secondary'
            }`}
          >
            2.
          </span>
          <div className="leading-tight">
            <div className="text-xs font-bold">
              {isAr ? 'فرز وتأكيد النتائج' : 'Staging Triage'}
            </div>
            <div
              className={`font-mono-audit text-[10px] ${
                step === 2 ? 'text-cyan-100/80' : 'text-ink-secondary'
              }`}
            >
              {isAr
                ? `(Staging Triage · ${stagingItems.length})`
                : `${stagingItems.length} Staged Item(s)`}
            </div>
          </div>
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-severity-criticalFg/30 bg-severity-criticalBg px-4 py-3 text-xs font-semibold text-severity-criticalFg">
          {error}
        </div>
      )}

      {successMsg && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-lifecycle-resolvedFg/30 bg-lifecycle-resolvedBg px-4 py-3 text-xs font-semibold text-lifecycle-resolvedFg">
          <span>{successMsg}</span>
          <Link
            href={`/assessments/${assessmentId}/findings`}
            className="font-bold underline hover:opacity-80"
          >
            {isAr ? 'فتح سجل الثغرات ←' : 'Open Findings Register →'}
          </Link>
        </div>
      )}

      {step === 1 ? (
        <div className="space-y-6">
          {/* 3 Large Scanner Selector Cards */}
          <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
            {TOOL_CARDS.map((card) => {
              const Icon = card.icon;
              const selected = selectedTool === card.tool;
              return (
                <button
                  key={card.tool}
                  type="button"
                  onClick={() => setSelectedTool(card.tool)}
                  className={`relative flex flex-col items-center rounded-2xl border p-6 text-center transition ${
                    selected
                      ? 'border-2 border-[#0D9488] bg-surface shadow-cyber-glow dark:border-cyan-400'
                      : 'border-border bg-surface shadow-card hover:border-brand/40'
                  }`}
                >
                  {selected && (
                    <span className="absolute end-3.5 top-3.5 flex h-6 w-6 items-center justify-center rounded-full bg-[#0D9488] text-white shadow-sm dark:bg-cyan-400 dark:text-[#071120]">
                      <Check className="h-3.5 w-3.5 stroke-[3]" />
                    </span>
                  )}

                  <div
                    className={`mb-4 flex h-16 w-16 items-center justify-center rounded-2xl bg-gradient-to-br ${card.badgeGradient} shadow-lg`}
                  >
                    <Icon className={`h-8 w-8 ${card.iconColor}`} />
                  </div>

                  <div className="font-display text-base font-extrabold text-ink-primary">
                    {card.name}
                  </div>
                  <span className="mt-1.5 inline-flex rounded-md bg-subtle px-2.5 py-0.5 font-mono-audit text-[11px] font-bold text-ink-secondary">
                    {card.formats}
                  </span>
                  <p className="mt-2.5 text-xs leading-relaxed text-ink-secondary">
                    {isAr ? card.descAr : card.descEn}
                  </p>
                </button>
              );
            })}
          </div>

          {/* Hardened Dropzone Card */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragActive(true);
            }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              const file = e.dataTransfer.files?.[0];
              if (file) handleFileUpload(file);
            }}
            className={`overflow-hidden rounded-2xl border-2 border-dashed transition ${
              dragActive
                ? 'border-[#0D9488] bg-brand-soft/40 dark:border-cyan-400'
                : 'border-border bg-surface shadow-card'
            }`}
          >
            <div className="flex flex-col items-center justify-center px-6 py-10 text-center">
              <div className="mb-3 flex h-14 w-14 items-center justify-center rounded-2xl bg-gradient-to-b from-cyan-500/15 to-[#0F1E3A]/15 text-[#0F1E3A] ring-1 ring-border dark:from-cyan-400/20 dark:to-indigo-500/20 dark:text-cyan-300">
                <CloudUpload className="h-7 w-7" />
              </div>

              <label className="cursor-pointer rounded-xl bg-[#0B182E] px-6 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-[#14284B] dark:bg-gradient-to-r dark:from-cyan-500 dark:to-indigo-500 dark:hover:opacity-90">
                {uploading
                  ? isAr
                    ? 'جاري التحليل وكشف التكرار...'
                    : 'Parsing & Deduplicating...'
                  : isAr
                    ? `اختيار ملف ${activeToolMeta.accept}`
                    : `Select ${activeToolMeta.accept} File`}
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

              <p className="mt-3 text-sm font-bold text-ink-primary">
                {isAr
                  ? `اسحب وأفلت الملف هنا أو تصفح · Upload ${activeToolMeta.name} Report`
                  : `Drag & drop file here or browse · Upload ${activeToolMeta.name} Report`}
              </p>
              <p className="mt-1 max-w-lg text-xs text-ink-secondary">
                {isAr
                  ? 'تنتقل النتائج أولاً إلى جدول الفرز المرحلي (Staging Triage) لاستبعاد التكرار والنتائج الخاطئة قبل اعتمادها في التقرير الرسمي.'
                  : 'Parsed items land in a Staging Review table first so you can filter duplicates and false positives before promoting findings to your official report.'}
              </p>
            </div>

            {/* Hardened Security Strip */}
            <div className="flex flex-wrap items-center justify-center gap-2.5 border-t border-border bg-subtle/70 px-5 py-3 text-xs font-medium text-ink-secondary">
              <span className="inline-flex h-6 w-6 items-center justify-center rounded-lg bg-[#0F1E3A] text-cyan-300 dark:bg-cyan-500/20">
                <Lock className="h-3.5 w-3.5" />
              </span>
              <span className="font-mono-audit text-[11px] font-semibold">
                XXE (CWE-611) &amp; XML Bomb Protected · SHA-256 Deduplicated · Auto-Redacted HTTP
                PoCs
              </span>
            </div>
          </div>

          {/* Import History */}
          {history.length > 0 && (
            <div className="overflow-hidden rounded-2xl border border-border bg-surface shadow-card">
              <div className="border-b border-border px-5 py-3.5 text-xs font-bold text-ink-primary">
                {isAr ? 'عمليات الاستيراد السابقة · Recent Scan Imports' : 'Recent Scan Imports'}
              </div>
              <div className="divide-y divide-border">
                {history.map((h) => (
                  <div
                    key={h.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="rounded-full bg-brand-soft px-2.5 py-0.5 font-mono-audit text-[10px] font-bold text-brand">
                        {h.sourceTool}
                      </span>
                      <span className="font-mono-audit font-semibold text-ink-primary">
                        {h.originalFilename}
                      </span>
                      <span className="text-ink-secondary">
                        ({h.parsedCount} staged · {h.status})
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => handleInspectHistory(h.id)}
                      className="rounded-xl border border-border bg-canvas px-3.5 py-1.5 font-semibold text-ink-primary transition hover:border-brand hover:text-brand"
                    >
                      {isAr ? 'مراجعة الفرز ←' : 'Review Staging →'}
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
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-border bg-surface p-4 shadow-card">
            <div className="text-xs">
              <span className="rounded-full bg-brand-soft px-2.5 py-0.5 font-mono-audit font-bold text-brand">
                {activeImport?.sourceTool}
              </span>{' '}
              <strong className="font-mono-audit text-ink-primary">
                {activeImport?.originalFilename}
              </strong>
              <span className="ms-2 text-ink-secondary">
                {isAr
                  ? `· ${stagingItems.length} نتيجة محللة${
                      activeImport?.discoveredAssetsCount
                        ? ` · +${activeImport.discoveredAssetsCount} أصل جديد مكتشف`
                        : ''
                    }`
                  : `· ${stagingItems.length} parsed findings${
                      activeImport?.discoveredAssetsCount
                        ? ` · +${activeImport.discoveredAssetsCount} new asset(s) discovered`
                        : ''
                    }`}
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
                className="rounded-xl border border-border bg-canvas px-3.5 py-2 text-xs font-semibold text-ink-primary transition hover:border-brand"
              >
                {isAr ? 'تحديد كل الجديد' : 'Select All New'}
              </button>
              <button
                type="button"
                disabled={committing || selectedIds.size === 0}
                onClick={handleCommit}
                className="rounded-xl bg-[#0B182E] px-4 py-2 text-xs font-bold text-white transition hover:bg-[#14284B] disabled:opacity-50 dark:bg-gradient-to-r dark:from-cyan-500 dark:to-indigo-500"
              >
                {committing
                  ? isAr
                    ? 'جاري الاعتماد...'
                    : 'Committing...'
                  : isAr
                    ? `اعتماد الثغرات المحددة (${selectedIds.size})`
                    : `Commit Selected Findings (${selectedIds.size})`}
              </button>
            </div>
          </div>

          <div className="overflow-x-auto rounded-2xl border border-border bg-surface shadow-card">
            <table className="w-full border-collapse text-start text-xs">
              <thead>
                <tr className="border-b border-border bg-subtle/70 text-ink-secondary">
                  <th className="w-10 px-4 py-3 text-center">{isAr ? 'تحديد' : 'Pick'}</th>
                  <th className="px-4 py-3 text-start font-bold">
                    {isAr ? 'حالة الفرز' : 'Triage Status'}
                  </th>
                  <th className="px-4 py-3 text-start font-bold">
                    {isAr ? 'الثغرة ونقطة النهاية' : 'Finding & Endpoint'}
                  </th>
                  <th className="px-4 py-3 text-start font-bold">OWASP / CWE</th>
                  <th className="px-4 py-3 text-start font-bold">
                    {isAr ? 'الخطورة المقدرة' : 'Est. Severity'}
                  </th>
                  <th className="px-4 py-3 text-start font-bold">
                    {isAr ? 'إجراء' : 'Action'}
                  </th>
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
                      className={`${isFP ? 'opacity-60' : ''} transition hover:bg-subtle/40`}
                    >
                      <td className="px-4 py-3 text-center">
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
                      <td className="px-4 py-3">
                        <TriageBadge
                          status={item.triageStatus}
                          matchedCode={item.matchedFinding?.findingCode}
                          isAr={isAr}
                        />
                      </td>
                      <td className="px-4 py-3">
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
                      <td className="px-4 py-3 font-mono-audit text-ink-secondary">
                        {item.owaspCategory ?? 'A05:2021'}
                        {item.cweId ? ` · ${item.cweId}` : ''}
                      </td>
                      <td className="px-4 py-3">
                        <SeverityBadge severity={item.estimatedSeverity} />
                      </td>
                      <td className="px-4 py-3">
                        {!isImported && (
                          <button
                            type="button"
                            onClick={() => handleToggleFalsePositive(item)}
                            className="rounded-lg border border-border bg-canvas px-2.5 py-1 text-[11px] font-semibold text-ink-secondary transition hover:border-brand hover:text-ink-primary"
                          >
                            {isFP
                              ? isAr
                                ? 'استعادة كجديد'
                                : 'Restore as New'
                              : isAr
                                ? 'تصنيف كـ False Positive'
                                : 'Mark False Positive'}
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
