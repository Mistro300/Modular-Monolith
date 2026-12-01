'use client';

import React, { useEffect, useState } from 'react';
import {
  Ban,
  Camera,
  Check,
  Copy,
  Download,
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
    return <div className="p-10 text-center text-sm text-ink-secondary">Preparing audit report...</div>;
  }

  if (!payload) {
    return (
      <div className="rounded-lg border border-border bg-surface p-8 text-center text-sm text-severity-criticalFg">
        {error ?? 'Report data unavailable'}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* REPORT ACTION BAR (Hidden on Print via .no-print) */}
      <div className="no-print mx-auto max-w-[900px] space-y-3 rounded-xl border border-border bg-surface p-4 shadow-xs">
        <div className="flex flex-wrap items-center justify-between gap-3">
          {/* View Mode Switcher */}
          <div className="inline-flex rounded-md border border-border bg-canvas p-0.5 text-xs font-semibold">
            {(['FULL', 'EXECUTIVE', 'TECHNICAL'] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setViewMode(m)}
                className={`rounded px-3 py-1.5 transition ${
                  viewMode === m ? 'bg-brand text-white' : 'text-ink-secondary hover:text-ink-primary'
                }`}
              >
                {m === 'FULL' ? 'Full Report' : m === 'EXECUTIVE' ? 'Executive Only' : 'Technical Only'}
              </button>
            ))}
          </div>

          {/* Export & Share Actions */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-canvas px-3 py-1.5 text-xs font-semibold text-ink-primary hover:border-brand"
            >
              <Printer className="h-3.5 w-3.5 text-brand" /> Print Preview
            </button>

            <button
              type="button"
              disabled={exportingPdf}
              onClick={handleDownloadPdf}
              className="inline-flex items-center gap-1.5 rounded-md bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60"
            >
              <Download className="h-3.5 w-3.5" />
              {exportingPdf ? 'Rendering PDF...' : 'Export PDF'}
            </button>

            {!isClientViewer && (
              <button
                type="button"
                onClick={() => {
                  setPublishedShareUrl(null);
                  setShowPublish(true);
                }}
                className="inline-flex items-center gap-1.5 rounded-md border border-brand bg-brand-soft px-3 py-1.5 text-xs font-semibold text-brand hover:bg-brand hover:text-white"
              >
                <Share2 className="h-3.5 w-3.5" /> Publish Snapshot &amp; Share
              </button>
            )}
          </div>
        </div>

        {/* Filter Toggles */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border pt-2.5 text-xs text-ink-secondary">
          <div className="flex items-center gap-4">
            <label className="inline-flex cursor-pointer items-center gap-1.5">
              <input
                type="checkbox"
                checked={includeInfo}
                onChange={(e) => setIncludeInfo(e.target.checked)}
              />
              Include Informational Findings
            </label>
            <label className="inline-flex cursor-pointer items-center gap-1.5">
              <input
                type="checkbox"
                checked={includeRawPoc}
                onChange={(e) => setIncludeRawPoc(e.target.checked)}
              />
              Include Raw HTTP PoC &amp; Evidence
            </label>
          </div>
          <span className="font-mono-audit text-[11px]">
            Snapshots Frozen: {snapshots.length}
          </span>
        </div>

        {/* Snapshots Strip */}
        {!isClientViewer && snapshots.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 border-t border-border pt-2.5 text-[11px]">
            <span className="inline-flex items-center gap-1 font-semibold text-ink-secondary">
              <Camera className="h-3.5 w-3.5 text-brand" /> Frozen Versions:
            </span>
            {snapshots.slice(0, 4).map((s) => (
              <div
                key={s.id}
                className="inline-flex items-center gap-1.5 rounded border border-border bg-canvas px-2 py-0.5 font-mono-audit"
              >
                <span className="font-bold text-ink-primary">{s.versionLabel}</span>
                {s.revokedAt ? (
                  <span className="text-severity-criticalFg">(Revoked)</span>
                ) : (
                  <button
                    type="button"
                    onClick={() => handleRevoke(s.id)}
                    title="Revoke Client Share Link"
                    className="inline-flex items-center gap-0.5 text-severity-criticalFg hover:underline"
                  >
                    <Ban className="h-3 w-3" /> Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        )}

        {error && (
          <div className="rounded bg-severity-criticalBg px-3 py-1.5 text-xs font-medium text-severity-criticalFg">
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
        <div className="no-print fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
          <div className="w-full max-w-md space-y-4 rounded-xl border border-border bg-surface p-6 shadow-xl">
            <h2 className="font-display text-base font-bold text-ink-primary">
              Publish Frozen Report Snapshot
            </h2>

            {publishedShareUrl ? (
              <div className="space-y-3">
                <p className="text-xs text-ink-secondary">
                  Snapshot frozen cleanly. Copy this one-time secure client share link now (stored
                  hashed as SHA-256 on the server):
                </p>
                <div className="rounded border border-border bg-canvas p-2.5 font-mono-audit text-xs break-all text-ink-primary">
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
                    className="inline-flex items-center gap-1 rounded bg-brand px-3.5 py-2 text-xs font-semibold text-white"
                  >
                    {copiedLink ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedLink ? 'Copied' : 'Copy Share Link'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowPublish(false)}
                    className="rounded border border-border px-3.5 py-2 text-xs font-semibold text-ink-secondary"
                  >
                    Done
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handlePublishSnapshot} className="space-y-3.5">
                <div>
                  <label className="mb-1 block text-xs font-semibold text-ink-secondary">
                    Version Label
                  </label>
                  <input
                    type="text"
                    required
                    value={versionLabel}
                    onChange={(e) => setVersionLabel(e.target.value)}
                    className="w-full rounded border border-border bg-canvas px-3 py-2 font-mono-audit text-xs text-ink-primary"
                  />
                </div>

                <label className="flex cursor-pointer items-center gap-2 text-xs font-semibold text-ink-primary">
                  <input
                    type="checkbox"
                    checked={enableShare}
                    onChange={(e) => setEnableShare(e.target.checked)}
                  />
                  Generate Time-Limited Client Share Link (14 Days)
                </label>

                {enableShare && (
                  <div>
                    <label className="mb-1 block text-xs font-semibold text-ink-secondary">
                      Access Passcode (Recommended — 6 digits)
                    </label>
                    <input
                      type="text"
                      dir="ltr"
                      value={passcode}
                      onChange={(e) => setPasscode(e.target.value)}
                      placeholder="246810"
                      className="w-full rounded border border-border bg-canvas px-3 py-2 font-mono-audit text-xs text-ink-primary"
                    />
                  </div>
                )}

                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowPublish(false)}
                    className="rounded border border-border px-4 py-2 text-xs font-semibold text-ink-secondary"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="rounded bg-brand px-4 py-2 text-xs font-semibold text-white hover:bg-brand-hover"
                  >
                    Freeze &amp; Publish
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
