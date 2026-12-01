'use client';

import React, { useState } from 'react';
import { CheckCircle2, Clock, RefreshCw, ShieldCheck, XCircle } from 'lucide-react';
import { FindingStatus } from '@vulnops/shared-types';
import { apiFetch } from '@/lib/api-client';
import { useAuth } from '@/lib/auth-context';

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

function RetestStatusBadge({ status }: { status: RetestRecord['status'] }) {
  if (status === 'PASSED_FIXED') {
    return (
      <span className="inline-flex items-center gap-1 rounded bg-lifecycle-resolvedBg px-2 py-0.5 text-[11px] font-semibold text-lifecycle-resolvedFg">
        <CheckCircle2 className="h-3 w-3" /> Passed — Fixed
      </span>
    );
  }
  if (status === 'FAILED_STILL_VULNERABLE') {
    return (
      <span className="inline-flex items-center gap-1 rounded bg-severity-criticalBg px-2 py-0.5 text-[11px] font-semibold text-severity-criticalFg">
        <XCircle className="h-3 w-3" /> Failed — Still Vulnerable
      </span>
    );
  }
  if (status === 'PARTIALLY_FIXED') {
    return (
      <span className="inline-flex items-center gap-1 rounded bg-doc-tlpAmberBg px-2 py-0.5 text-[11px] font-semibold text-doc-tlpAmberFg">
        Partially Fixed
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded bg-lifecycle-retestBg px-2 py-0.5 text-[11px] font-semibold text-lifecycle-retestFg">
      <Clock className="h-3 w-3" /> Retest Requested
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
    <div className="space-y-4 rounded-lg border border-border bg-surface p-4">
      <div className="flex items-center justify-between border-b border-border pb-2.5">
        <div className="flex items-center gap-2">
          <RefreshCw className="h-4 w-4 text-brand" />
          <div>
            <h3 className="font-display text-sm font-bold text-ink-primary">
              Remediation &amp; Retest Verification Workflow
            </h3>
            <p className="text-xs text-ink-secondary">
              Clients request verification after patching; Pentesters verify and close findings.
            </p>
          </div>
        </div>
        <span className="rounded bg-subtle px-2 py-0.5 font-mono-audit text-[11px] font-semibold text-ink-secondary">
          {retests.length} cycle(s)
        </span>
      </div>

      {error && (
        <div className="rounded bg-severity-criticalBg px-3 py-2 text-xs font-medium text-severity-criticalFg">
          {error}
        </div>
      )}

      {/* Request Retest Form (Available to both Client Viewer & Pentesters) */}
      <form onSubmit={handleRequestRetest} className="space-y-2 rounded-md bg-canvas/70 p-3">
        <label className="block text-xs font-semibold text-ink-primary">
          Request Retest Verification (Fix Release / Patch Notes)
        </label>
        <textarea
          rows={2}
          required
          minLength={5}
          value={requestNotes}
          onChange={(e) => setRequestNotes(e.target.value)}
          placeholder="e.g., Deployed parameterized query fix in release v2.15.0; ready for pentester verification..."
          className="w-full rounded border border-border bg-surface p-2 text-xs text-ink-primary focus:border-brand focus:outline-none"
        />
        <div className="flex justify-end">
          <button
            type="submit"
            disabled={submittingRequest}
            className="inline-flex items-center gap-1.5 rounded bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {submittingRequest ? 'Submitting...' : 'Submit Retest Request'}
          </button>
        </div>
      </form>

      {/* Retest Timeline */}
      {retests.length === 0 ? (
        <p className="py-2 text-center text-xs text-ink-secondary">
          No retest requests recorded for this finding yet.
        </p>
      ) : (
        <div className="space-y-3">
          {retests.map((r) => {
            const isPending = r.status === 'REQUESTED' || r.status === 'IN_PROGRESS';
            return (
              <div key={r.id} className="rounded-md border border-border bg-canvas/40 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-ink-primary">
                    Requested by {r.requestedBy.fullName}
                    <span className="ms-2 font-mono-audit text-[10px] font-normal text-ink-secondary">
                      {new Date(r.requestedAt).toLocaleString()}
                    </span>
                  </div>
                  <RetestStatusBadge status={r.status} />
                </div>

                {r.requestNotes && (
                  <p className="mt-1.5 whitespace-pre-wrap text-ink-primary">{r.requestNotes}</p>
                )}

                {r.verifiedBy && (
                  <div className="mt-2.5 border-t border-border pt-2">
                    <div className="flex items-center gap-1.5 font-semibold text-brand">
                      <ShieldCheck className="h-3.5 w-3.5" />
                      Verified by {r.verifiedBy.fullName}
                      {r.verifiedAt && (
                        <span className="font-mono-audit text-[10px] font-normal text-ink-secondary">
                          ({new Date(r.verifiedAt).toLocaleString()})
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

                {/* Pentester / Lead Verification Action (NEVER shown to Client Viewer) */}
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
                            className="rounded border border-border bg-surface px-2.5 py-1.5 text-xs font-semibold text-ink-primary"
                          >
                            <option value="PASSED_FIXED">Passed — Mark Finding RESOLVED</option>
                            <option value="FAILED_STILL_VULNERABLE">
                              Failed — Still Vulnerable
                            </option>
                            <option value="PARTIALLY_FIXED">
                              Partially Fixed — Needs More Work
                            </option>
                          </select>
                        </div>
                        <textarea
                          rows={2}
                          required
                          minLength={5}
                          value={verificationNotes}
                          onChange={(e) => setVerificationNotes(e.target.value)}
                          placeholder="Verification evidence and retest observations..."
                          className="w-full rounded border border-border bg-surface p-2 text-xs text-ink-primary"
                        />
                        <div className="flex justify-end gap-2">
                          <button
                            type="button"
                            onClick={() => setVerifyingId(null)}
                            className="rounded border border-border px-3 py-1 text-xs text-ink-secondary"
                          >
                            Cancel
                          </button>
                          <button
                            type="submit"
                            disabled={submittingVerify}
                            className="rounded bg-lifecycle-resolvedFg px-3.5 py-1 text-xs font-semibold text-white hover:opacity-90"
                          >
                            {submittingVerify ? 'Saving...' : 'Confirm Verification'}
                          </button>
                        </div>
                      </form>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setVerifyingId(r.id)}
                        className="inline-flex items-center gap-1 rounded border border-brand bg-brand-soft px-3 py-1 text-xs font-semibold text-brand hover:bg-brand hover:text-white"
                      >
                        <ShieldCheck className="h-3.5 w-3.5" /> Record Verification Outcome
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
