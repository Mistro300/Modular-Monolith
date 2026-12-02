'use client';

import React, { useState } from 'react';
import { CheckCircle2, Clock, RefreshCw, ShieldCheck, XCircle } from 'lucide-react';
import { FindingStatus } from '@vulnops/shared-types';
import { apiFetch } from '@/lib/api-client';
import { useAuth } from '@/lib/auth-context';
import { useAppLocale } from '@/lib/intl-provider';

export interface RetestRecord {
  id: string;
  status:
    | 'REQUESTED'
    | 'IN_PROGRESS'
    | 'PASSED_FIXED'
    | 'FAILED_STILL_VULNERABLE'
    | 'PARTIALLY_FIXED';
  requestNotes?: string | null;
  verificationNotes?: string | null;
  requestedAt: string;
  verifiedAt?: string | null;
  requestedBy: { id: string; fullName: string };
  verifiedBy?: { id: string; fullName: string } | null;
}

function RetestStatusBadge({
  status,
  isAr,
}: {
  status: RetestRecord['status'];
  isAr: boolean;
}) {
  if (status === 'PASSED_FIXED') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-lifecycle-resolvedBg px-2.5 py-0.5 text-[11px] font-bold text-lifecycle-resolvedFg">
        <CheckCircle2 className="h-3 w-3" /> {isAr ? 'ناجح — تم الحل' : 'Passed — Fixed'}
      </span>
    );
  }
  if (status === 'FAILED_STILL_VULNERABLE') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-severity-criticalBg px-2.5 py-0.5 text-[11px] font-bold text-severity-criticalFg">
        <XCircle className="h-3 w-3" /> {isAr ? 'فشل — ما زال مصاباً' : 'Failed — Still Vulnerable'}
      </span>
    );
  }
  if (status === 'PARTIALLY_FIXED') {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-doc-tlpAmberBg px-2.5 py-0.5 text-[11px] font-bold text-doc-tlpAmberFg">
        {isAr ? 'تم الحل جزئياً' : 'Partially Fixed'}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-lifecycle-retestBg px-2.5 py-0.5 text-[11px] font-bold text-lifecycle-retestFg">
      <Clock className="h-3 w-3" /> {isAr ? 'بانتظار إعادة الفحص' : 'Retest Requested'}
    </span>
  );
}

export function RetestPanel({
  assessmentId,
  findingId,
  retests,
  onRetestsUpdated,
}: {
  assessmentId: string;
  findingId: string;
  retests: RetestRecord[];
  onRetestsUpdated: (nextRetests: RetestRecord[], newStatus: FindingStatus) => void;
}) {
  const { isClientViewer } = useAuth();
  const { locale } = useAppLocale();
  const isAr = locale === 'ar';

  const [requestNotes, setRequestNotes] = useState('');
  const [submittingRequest, setSubmittingRequest] = useState(false);

  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<
    'PASSED_FIXED' | 'FAILED_STILL_VULNERABLE' | 'PARTIALLY_FIXED'
  >('PASSED_FIXED');
  const [verificationNotes, setVerificationNotes] = useState('');
  const [submittingVerify, setSubmittingVerify] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleRequestRetest(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmittingRequest(true);
    try {
      const created = await apiFetch<RetestRecord>(
        `/assessments/${assessmentId}/findings/${findingId}/retests`,
        {
          method: 'POST',
          body: JSON.stringify({ requestNotes: requestNotes.trim() }),
        },
      );
      setRequestNotes('');
      onRetestsUpdated([created, ...retests], FindingStatus.RETEST_REQUESTED);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to request retest');
    } finally {
      setSubmittingRequest(false);
    }
  }

  async function handleVerifyRetest(e: React.FormEvent, retestId: string) {
    e.preventDefault();
    setError(null);
    setSubmittingVerify(true);
    try {
      const verified = await apiFetch<RetestRecord & { newFindingStatus: FindingStatus }>(
        `/assessments/${assessmentId}/findings/${findingId}/retests/${retestId}/verify`,
        {
          method: 'PATCH',
          body: JSON.stringify({
            outcome,
            verificationNotes: verificationNotes.trim(),
          }),
        },
      );
      setVerifyingId(null);
      setVerificationNotes('');
      const updatedList = retests.map((r) => (r.id === retestId ? verified : r));
      onRetestsUpdated(updatedList, verified.newFindingStatus);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to verify retest');
    } finally {
      setSubmittingVerify(false);
    }
  }

  return (
    <div className="space-y-4 rounded-2xl border border-border bg-surface p-5 shadow-card">
      <div className="flex items-center justify-between border-b border-border pb-3">
        <div className="flex items-center gap-2.5">
          <RefreshCw className="h-4 w-4 text-brand-accent" />
          <div>
            <h3 className="font-display text-sm font-extrabold text-ink-primary">
              {isAr
                ? 'سير عمل المعالجة وإعادة الفحص · Retest Verification'
                : 'Remediation & Retest Verification Workflow'}
            </h3>
            <p className="text-xs text-ink-secondary">
              {isAr
                ? 'يطلب العميل التحقق بعد الترقيع؛ ويتحقق مختبر الاختراق ويغلق الثغرة.'
                : 'Clients request verification after patching; Pentesters verify and close findings.'}
            </p>
          </div>
        </div>
        <span className="rounded-full bg-subtle px-2.5 py-0.5 font-mono-audit text-[11px] font-bold text-ink-secondary">
          {retests.length} {isAr ? 'دورة' : 'cycle(s)'}
        </span>
      </div>

      {error && (
        <div className="rounded-xl bg-severity-criticalBg px-3 py-2 text-xs font-semibold text-severity-criticalFg">
          {error}
        </div>
      )}

      {/* Request Retest Form */}
      <form onSubmit={handleRequestRetest} className="space-y-2.5 rounded-xl bg-canvas/70 p-3.5">
        <label className="block text-xs font-bold text-ink-primary">
          {isAr
            ? 'طلب التحقق من المعالجة (ملاحظات الإصلاح / الإصدار)'
            : 'Request Retest Verification (Fix Release / Patch Notes)'}
        </label>
        <textarea
          rows={2}
          required
          minLength={5}
          value={requestNotes}
          onChange={(e) => setRequestNotes(e.target.value)}
          placeholder={
            isAr
              ? 'مثال: تم تطبيق الاستعلامات المعلَّمة في الإصدار v2.15.0 وجاهز للتحقق...'
              : 'e.g., Deployed parameterized query fix in release v2.15.0; ready for pentester verification...'
          }
          className="w-full rounded-xl border border-border bg-surface p-2.5 text-xs text-ink-primary focus:border-brand focus:outline-none"
        />
        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submittingRequest}
            className="inline-flex items-center gap-1.5 rounded-xl bg-[#0B182E] px-4 py-2 text-xs font-bold text-white hover:bg-[#14284B] disabled:opacity-60 dark:bg-cyan-500 dark:text-[#071120]"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {submittingRequest
              ? isAr
                ? 'جاري الإرسال...'
                : 'Submitting...'
              : isAr
                ? 'إرسال طلب إعادة الفحص'
                : 'Submit Retest Request'}
          </button>
        </div>
      </form>

      {/* Retest Timeline */}
      {retests.length === 0 ? (
        <p className="py-2 text-center text-xs text-ink-secondary">
          {isAr
            ? 'لا توجد طلبات إعادة فحص مسجلة لهذه الثغرة بعد.'
            : 'No retest requests recorded for this finding yet.'}
        </p>
      ) : (
        <div className="space-y-3">
          {retests.map((r) => {
            const isPending = r.status === 'REQUESTED' || r.status === 'IN_PROGRESS';
            return (
              <div
                key={r.id}
                className="rounded-xl border border-border bg-canvas/50 p-3.5 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-ink-primary">
                    {isAr
                      ? `طلب بواسطة ${r.requestedBy.fullName}`
                      : `Requested by ${r.requestedBy.fullName}`}
                    <span className="ms-2 font-mono-audit text-[10px] font-normal text-ink-secondary">
                      {new Date(r.requestedAt).toLocaleString(isAr ? 'ar-EG' : 'en-US')}
                    </span>
                  </div>
                  <RetestStatusBadge status={r.status} isAr={isAr} />
                </div>

                {r.requestNotes && (
                  <p className="mt-1.5 whitespace-pre-wrap text-ink-primary">{r.requestNotes}</p>
                )}

                {r.verifiedBy && (
                  <div className="mt-2.5 border-t border-border pt-2">
                    <div className="flex items-center gap-1.5 font-semibold text-brand">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      {isAr
                        ? `تم التحقق بواسطة ${r.verifiedBy.fullName}`
                        : `Verified by ${r.verifiedBy.fullName}`}
                      {r.verifiedAt && (
                        <span className="font-mono-audit text-[10px] font-normal text-ink-secondary">
                          ({new Date(r.verifiedAt).toLocaleString(isAr ? 'ar-EG' : 'en-US')})
                        </span>
                      )}
                    </div>
                    {r.verificationNotes && (
                      <p className="mt-1 whitespace-pre-wrap text-ink-secondary">
                        {r.verificationNotes}
                      </p>
                    )}
                  </div>
                )}

                {!isClientViewer && isPending && (
                  <div className="mt-3 border-t border-dashed border-border pt-2.5">
                    {verifyingId === r.id ? (
                      <form
                        onSubmit={(e) => handleVerifyRetest(e, r.id)}
                        className="space-y-2.5"
                      >
                        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                          <select
                            value={outcome}
                            onChange={(e) => setOutcome(e.target.value as any)}
                            className="rounded-xl border border-border bg-surface px-3 py-1.5 text-xs font-semibold text-ink-primary"
                          >
                            <option value="PASSED_FIXED">
                              {isAr ? 'ناجح — إغلاق الثغرة (RESOLVED)' : 'Passed — Mark Finding RESOLVED'}
                            </option>
                            <option value="FAILED_STILL_VULNERABLE">
                              {isAr ? 'فشل — ما زال مصاباً' : 'Failed — Still Vulnerable'}
                            </option>
                            <option value="PARTIALLY_FIXED">
                              {isAr ? 'حل جزئي — يحتاج استكمال' : 'Partially Fixed — Needs More Work'}
                            </option>
                          </select>
                        </div>
                        <textarea
                          rows={2}
                          required
                          minLength={5}
                          value={verificationNotes}
                          onChange={(e) => setVerificationNotes(e.target.value)}
                          placeholder={
                            isAr
                              ? 'ملاحظات وأدلة التحقق من إعادة الفحص...'
                              : 'Verification evidence and retest observations...'
                          }
                          className="w-full rounded-xl border border-border bg-surface p-2.5 text-xs text-ink-primary"
                        />
                        <div className="flex justify-end gap-2">
                          <button
                            type="button"
                            onClick={() => setVerifyingId(null)}
                            className="rounded-xl border border-border px-3 py-1.5 text-xs font-semibold text-ink-secondary"
                          >
                            {isAr ? 'إلغاء' : 'Cancel'}
                          </button>
                          <button
                            type="submit"
                            disabled={submittingVerify}
                            className="rounded-xl bg-[#059669] px-4 py-1.5 text-xs font-bold text-white hover:bg-[#047857]"
                          >
                            {submittingVerify
                              ? isAr
                                ? 'جاري الحفظ...'
                                : 'Saving...'
                              : isAr
                                ? 'تأكيد نتيجة التحقق'
                                : 'Confirm Verification'}
                          </button>
                        </div>
                      </form>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setVerifyingId(r.id)}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-brand bg-brand-soft px-3.5 py-1.5 text-xs font-bold text-brand hover:bg-brand hover:text-white"
                      >
                        <ShieldCheck className="h-3.5 w-3.5" />
                        {isAr ? 'تسجيل نتيجة إعادة الفحص' : 'Record Verification Outcome'}
                      </button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
