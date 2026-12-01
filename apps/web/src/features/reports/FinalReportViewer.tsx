'use client';

import React, { useEffect, useState } from 'react';
import {
  Ban,
  Camera,
  Check,
  Copy,
  Download,
  FileDown,
  Printer,
  Share2,
} from 'lucide-react';
import { apiFetch, getAccessToken, isStandaloneDemoActive } from '@/lib/api-client';
import { useAuth } from '@/lib/auth-context';
import { ReportDocumentSheet, ReportPayloadData } from './ReportDocumentSheet';

interface SnapshotMeta {
  id: string;
  versionLabel: string;
  reportType: string;
  classification: string;
  expiresAt: string | null;
  revokedAt: string | null;
  createdAt: string;
}

export function FinalReportViewer({ assessmentId }: { assessmentId: string }) {
  const { isClientViewer } = useAuth();
  const [payload, setPayload] = useState<ReportPayloadData | null>(null);
  const [snapshots, setSnapshots] = useState<SnapshotMeta[]>([]);
  const [loading, setLoading] = useState(true);
  const [exportingPdf, setExportingPdf] = useState(false);

  // Report view & export options
  const [viewMode, setViewMode] = useState<'FULL' | 'EXECUTIVE' | 'TECHNICAL'>('FULL');
  const [includeInfo, setIncludeInfo] = useState(true);
  const [includeRawPoc, setIncludeRawPoc] = useState(true);

  // Publish Snapshot & Share Modal
  const [showPublish, setShowPublish] = useState(false);
  const [versionLabel, setVersionLabel] = useState('v1.1-Final');
  const [enableShare, setEnableShare] = useState(true);
  const [passcode, setPasscode] = useState('246810');
  const [publishedShareUrl, setPublishedShareUrl] = useState<string | null>(null);
  const [copiedLink, setCopiedLink] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadAll() {
    setLoading(true);
    try {
      const [live, snaps] = await Promise.all([
        apiFetch<ReportPayloadData>(`/assessments/${assessmentId}/reports/live`),
        apiFetch<SnapshotMeta[]>(`/assessments/${assessmentId}/reports/snapshots`),
      ]);
      setPayload(live);
      setSnapshots(snaps);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load report');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadAll();
  }, [assessmentId]);

  async function handleDownloadPdf() {
    if (isStandaloneDemoActive()) {
      window.print();
      return;
    }
    setError(null);
    setExportingPdf(true);
    try {
      const apiBase = process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:4000/api/v1';
      const token = getAccessToken();
      const res = await fetch(`${apiBase}/assessments/${assessmentId}/reports/export-pdf`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        body: JSON.stringify({
          reportType: viewMode,
          includeInfo,
          includeRawPoc,
        }),
      });
      if (!res.ok) throw new Error(`PDF export failed (${res.status})`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `Security_Report_${viewMode}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'PDF export error');
    } finally {
      setExportingPdf(false);
    }
  }

  async function handlePublishSnapshot(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const res = await apiFetch<{ shareToken: string | null }>(
        `/assessments/${assessmentId}/reports/snapshots`,
        {
          method: 'POST',
          body: JSON.stringify({
            versionLabel,
            reportType: viewMode,
            enableShareLink: enableShare,
            passcode: enableShare && passcode.trim() ? passcode.trim() : undefined,
          }),
        },
      );

      if (res.shareToken && typeof window !== 'undefined') {
        setPublishedShareUrl(`${window.location.origin}/shared/${res.shareToken}`);
      } else {
        setShowPublish(false);
      }
      loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to publish snapshot');
    }
  }

  async function handleRevoke(snapshotId: string) {
    await apiFetch(`/assessments/${assessmentId}/reports/snapshots/${snapshotId}/revoke`, {
      method: 'PATCH',
    });
    loadAll();
  }

  if (loading) {
    return (
      <div className="p-10 text-center text-sm text-ink-secondary">
        جاري تجهيز التقرير الأمني الرسمي...
      </div>
    );
  }

  if (!payload) {
    return (
      <div className="rounded-2xl border border-border bg-surface p-8 text-center text-sm text-severity-criticalFg shadow-card">
        {error ?? 'Report data unavailable'}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* TOP ACTION BUTTONS BAR (Image 7 — Hidden on Print via .no-print) */}
      <div className="no-print mx-auto max-w-[900px] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={exportingPdf}
              onClick={handleDownloadPdf}
              className="inline-flex items-center gap-2 rounded-xl bg-[#0B182E] px-4 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-[#14284B] disabled:opacity-60 dark:bg-gradient-to-r dark:from-cyan-500 dark:to-indigo-500"
            >
              <FileDown className="h-4 w-4" />
              {exportingPdf ? 'جاري التصدير...' : 'تصدير · Export PDF'}
            </button>

            {!isClientViewer && (
              <button
                type="button"
                onClick={() => {
                  setPublishedShareUrl(null);
                  setShowPublish(true);
                }}
                className="inline-flex items-center gap-2 rounded-xl bg-[#0B182E] px-4 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-[#14284B] dark:border dark:border-cyan-400/40 dark:bg-[#111E35] dark:text-cyan-200 dark:hover:bg-[#182948]"
              >
                <Share2 className="h-4 w-4" />
                نشر ومشاركة · Publish Snapshot
              </button>
            )}
          </div>

          <button
            type="button"
            onClick={() => window.print()}
            className="inline-flex items-center gap-2 rounded-xl bg-[#0B182E] px-4 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-[#14284B] dark:border dark:border-border dark:bg-surface dark:text-ink-primary dark:hover:border-brand"
          >
            <Printer className="h-4 w-4" />
            معاينة الطباعة
          </button>
        </div>

        {/* SECONDARY CONTROL BAR (Image 7) */}
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-border bg-surface px-4 py-2.5 shadow-card">
          {/* View Mode Switcher */}
          <div className="inline-flex rounded-xl border border-border bg-canvas p-0.5 text-xs font-semibold">
            {(
              [
                { id: 'FULL', label: 'تقرير كامل' },
                { id: 'EXECUTIVE', label: 'ملخص تنفيذي' },
                { id: 'TECHNICAL', label: 'فني فقط' },
              ] as const
            ).map((m) => (
              <button
                key={m.id}
                type="button"
                onClick={() => setViewMode(m.id)}
                className={`rounded-lg px-3 py-1.5 transition ${
                  viewMode === m.id
                    ? 'bg-[#0B182E] text-white shadow-xs dark:bg-cyan-500 dark:text-[#071120]'
                    : 'text-ink-secondary hover:text-ink-primary'
                }`}
              >
                {m.label}
              </button>
            ))}
          </div>

          {/* Filter Toggles */}
          <div className="flex flex-wrap items-center gap-4 text-xs font-semibold text-ink-secondary">
            <label className="inline-flex cursor-pointer items-center gap-1.5">
              <input
                type="checkbox"
                checked={includeInfo}
                onChange={(e) => setIncludeInfo(e.target.checked)}
                className="accent-[#0D9488]"
              />
              تضمين معلومات
            </label>
            <label className="inline-flex cursor-pointer items-center gap-1.5">
              <input
                type="checkbox"
                checked={includeRawPoc}
                onChange={(e) => setIncludeRawPoc(e.target.checked)}
                className="accent-[#0D9488]"
              />
              Include PoC
            </label>
          </div>

          {/* Snapshots Pill Strip */}
          {!isClientViewer && (
            <div className="flex flex-wrap items-center gap-2 text-[11px]">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-border bg-canvas px-3 py-1 font-mono-audit font-semibold text-ink-secondary">
                <Camera className="h-3.5 w-3.5 text-brand-accent" />
                Snapshots Frozen: {snapshots.length}
              </span>
              {snapshots.slice(0, 2).map((s) => (
                <div
                  key={s.id}
                  className="inline-flex items-center gap-1.5 rounded-full border border-border bg-canvas px-2.5 py-1 font-mono-audit"
                >
                  <span className="font-bold text-ink-primary">({s.versionLabel})</span>
                  {s.revokedAt ? (
                    <span className="text-severity-criticalFg">ملغى</span>
                  ) : (
                    <button
                      type="button"
                      onClick={() => handleRevoke(s.id)}
                      title="إلغاء رابط المشاركة"
                      className="inline-flex items-center gap-0.5 font-sans font-bold text-severity-criticalFg hover:underline"
                    >
                      <Ban className="h-3 w-3" /> إلغاء
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {error && (
          <div className="rounded-xl border border-severity-criticalFg/30 bg-severity-criticalBg px-4 py-2 text-xs font-semibold text-severity-criticalFg">
            {error}
          </div>
        )}
      </div>

      {/* OFFICIAL A4 REPORT DOCUMENT */}
      <ReportDocumentSheet
        payload={payload}
        viewMode={viewMode}
        includeInfo={includeInfo}
        includeRawPoc={includeRawPoc}
      />

      {/* PUBLISH FROZEN SNAPSHOT & CLIENT SHARE LINK MODAL */}
      {showPublish && (
        <div className="no-print fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs">
          <div className="w-full max-w-md space-y-4 rounded-2xl border border-border bg-surface p-6 shadow-2xl">
            <h2 className="font-display text-base font-extrabold text-ink-primary">
              نشر نسخة مجمدة ومشاركة الرابط · Publish Snapshot
            </h2>

            {publishedShareUrl ? (
              <div className="space-y-3">
                <p className="text-xs leading-relaxed text-ink-secondary">
                  تم تجميد نسخة التقرير بنجاح. انسخ رابط المشاركة الآمن أدناه (يُخزَّن مشفراً بتجزئة
                  SHA-256 على الخادم):
                </p>
                <div className="rounded-xl border border-border bg-canvas p-3 font-mono-audit text-xs break-all text-ink-primary">
                  {publishedShareUrl}
                </div>
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(publishedShareUrl);
                      setCopiedLink(true);
                      setTimeout(() => setCopiedLink(false), 1500);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-xl bg-[#0B182E] px-4 py-2 text-xs font-bold text-white dark:bg-cyan-500 dark:text-[#071120]"
                  >
                    {copiedLink ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedLink ? 'تم النسخ' : 'نسخ رابط المشاركة'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowPublish(false)}
                    className="rounded-xl border border-border px-4 py-2 text-xs font-semibold text-ink-secondary hover:text-ink-primary"
                  >
                    إغلاق
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handlePublishSnapshot} className="space-y-3.5">
                <div>
                  <label className="mb-1 block text-xs font-semibold text-ink-secondary">
                    رقم الإصدار · Version Label
                  </label>
                  <input
                    type="text"
                    required
                    value={versionLabel}
                    onChange={(e) => setVersionLabel(e.target.value)}
                    className="w-full rounded-xl border border-border bg-canvas px-3 py-2 font-mono-audit text-xs text-ink-primary focus:border-brand focus:outline-none"
                  />
                </div>

                <label className="flex cursor-pointer items-center gap-2 text-xs font-semibold text-ink-primary">
                  <input
                    type="checkbox"
                    checked={enableShare}
                    onChange={(e) => setEnableShare(e.target.checked)}
                    className="accent-[#0D9488]"
                  />
                  إنشاء رابط مشاركة مؤقت للعميل (14 يوماً)
                </label>

                {enableShare && (
                  <div>
                    <label className="mb-1 block text-xs font-semibold text-ink-secondary">
                      رمز المرور · Access Passcode (موصى به — 6 أرقام)
                    </label>
                    <input
                      type="text"
                      dir="ltr"
                      value={passcode}
                      onChange={(e) => setPasscode(e.target.value)}
                      placeholder="246810"
                      className="w-full rounded-xl border border-border bg-canvas px-3 py-2 font-mono-audit text-xs text-ink-primary focus:border-brand focus:outline-none"
                    />
                  </div>
                )}

                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowPublish(false)}
                    className="rounded-xl border border-border px-4 py-2 text-xs font-semibold text-ink-secondary hover:text-ink-primary"
                  >
                    إلغاء
                  </button>
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1.5 rounded-xl bg-[#0B182E] px-4 py-2 text-xs font-bold text-white hover:bg-[#14284B] dark:bg-cyan-500 dark:text-[#071120]"
                  >
                    <Download className="h-3.5 w-3.5" />
                    تجميد ونشر النسخة
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
