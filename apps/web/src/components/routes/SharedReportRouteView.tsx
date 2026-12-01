'use client';

import React, { useEffect, useState } from 'react';
import { useParams } from 'next/navigation';
import { Lock, Printer, ShieldCheck } from 'lucide-react';
import { ClassificationBadge } from '@/components/ui/Badges';
import { ReportDocumentSheet, ReportPayloadData } from '@/features/reports/ReportDocumentSheet';
import { apiFetch } from '@/lib/api-client';

interface SharedMeta {
  snapshotId: string;
  versionLabel: string;
  reportType: 'FULL' | 'EXECUTIVE' | 'TECHNICAL';
  classification: string;
  assessmentTitle: string;
  organizationName: string;
  requiresPasscode: boolean;
  locked: boolean;
  expiresAt: string | null;
}

export function SharedReportRouteView() {
  const params = useParams<{ token: string }>();
  const token =
    (typeof window !== 'undefined'
      ? window.location.pathname.split('/').filter(Boolean)[1]
      : undefined) ||
    params.token ||
    'demo-fintrust-q4-2026-report-token';

  const [meta, setMeta] = useState<SharedMeta | null>(null);
  const [payload, setPayload] = useState<ReportPayloadData | null>(null);
  const [viewMode, setViewMode] = useState<'FULL' | 'EXECUTIVE' | 'TECHNICAL'>('FULL');
  const [passcode, setPasscode] = useState('');
  const [loading, setLoading] = useState(true);
  const [unlocking, setUnlocking] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function unlockWithPasscode(code?: string) {
    setError(null);
    setUnlocking(true);
    try {
      const data = await apiFetch<{ payload: ReportPayloadData }>(
        `/shared-reports/${encodeURIComponent(token)}/unlock`,
        {
          method: 'POST',
          body: JSON.stringify({ passcode: code }),
          skipAuthRefresh: true,
        },
      );
      setPayload(data.payload);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to unlock report');
    } finally {
      setUnlocking(false);
    }
  }

  useEffect(() => {
    apiFetch<SharedMeta>(`/shared-reports/${encodeURIComponent(token)}/meta`, {
      skipAuthRefresh: true,
    })
      .then(async (m) => {
        setMeta(m);
        setViewMode(m.reportType);
        if (!m.requiresPasscode && !m.locked) {
          await unlockWithPasscode(undefined);
        }
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Unable to load report link'))
      .finally(() => setLoading(false));
  }, [token]);

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-sm text-ink-secondary">
        Verifying secure client share link...
      </div>
    );
  }

  if (payload) {
    return (
      <div className="min-h-screen bg-canvas p-6">
        <div className="no-print mx-auto mb-4 flex max-w-[900px] flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-surface px-4 py-3">
          <div className="flex items-center gap-2 text-xs font-semibold text-brand">
            <ShieldCheck className="h-4 w-4" />
            <span>Verified Frozen Client Report ({meta?.versionLabel})</span>
          </div>
          <div className="flex items-center gap-2">
            {(['FULL', 'EXECUTIVE', 'TECHNICAL'] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setViewMode(m)}
                className={`rounded px-2.5 py-1 text-xs font-semibold ${
                  viewMode === m ? 'bg-brand text-white' : 'bg-subtle text-ink-secondary'
                }`}
              >
                {m}
              </button>
            ))}
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1 rounded bg-brand px-3 py-1 text-xs font-semibold text-white"
            >
              <Printer className="h-3.5 w-3.5" /> Print / Save PDF
            </button>
          </div>
        </div>
        <ReportDocumentSheet payload={payload} viewMode={viewMode} />
      </div>
    );
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas p-4">
      <div className="w-full max-w-md rounded-xl border border-border bg-surface p-7 shadow-sm">
        <div className="mb-5 flex items-center justify-between border-b border-border pb-4">
          <div className="flex items-center gap-2 text-brand">
            <Lock className="h-5 w-5" />
            <span className="font-display text-sm font-bold">Protected Client Audit Report</span>
          </div>
          {meta && <ClassificationBadge level={meta.classification} />}
        </div>

        {meta ? (
          <>
            <div className="mb-5 rounded-lg bg-subtle/60 p-3.5 text-xs">
              <div className="font-semibold text-brand">{meta.organizationName}</div>
              <div className="mt-0.5 font-display text-sm font-bold text-ink-primary">
                {meta.assessmentTitle}
              </div>
              <div className="mt-1 font-mono-audit text-[11px] text-ink-secondary">
                Version: {meta.versionLabel}
              </div>
            </div>

            {error && (
              <div className="mb-4 rounded border border-severity-criticalFg/30 bg-severity-criticalBg px-3 py-2 text-xs font-medium text-severity-criticalFg">
                {error}
              </div>
            )}

            {meta.locked ? (
              <p className="text-xs font-semibold text-severity-criticalFg">
                This report link is locked after too many failed attempts.
              </p>
            ) : (
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  unlockWithPasscode(passcode.trim());
                }}
                className="space-y-4"
              >
                <div>
                  <label className="mb-1 block text-xs font-semibold text-ink-secondary">
                    Enter Report Access Passcode (Demo: 246810)
                  </label>
                  <input
                    type="password"
                    required
                    dir="ltr"
                    value={passcode}
                    onChange={(e) => setPasscode(e.target.value)}
                    placeholder="••••••"
                    className="w-full rounded-md border border-border bg-canvas px-3 py-2.5 text-center font-mono-audit text-lg tracking-widest text-ink-primary focus:border-brand focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={unlocking}
                  className="w-full rounded-md bg-brand px-4 py-2.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60"
                >
                  {unlocking ? 'Verifying Passcode...' : 'Unlock Security Report'}
                </button>
              </form>
            )}
          </>
        ) : (
          <div className="rounded bg-severity-criticalBg px-3 py-3 text-xs font-medium text-severity-criticalFg">
            {error ?? 'This shared report link is unavailable.'}
          </div>
        )}
      </div>
    </div>
  );
}
