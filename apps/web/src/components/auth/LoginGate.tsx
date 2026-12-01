'use client';

import React, { useState } from 'react';
import { Lock, ShieldCheck, UserCheck } from 'lucide-react';
import { useTranslations } from 'next-intl';
import { useAuth } from '@/lib/auth-context';

const DEMO_ACCOUNTS = [
  { label: 'AppSec Admin', role: 'ADMIN', email: 'admin@vulnops.demo' },
  { label: 'Lead Pentester', role: 'LEAD', email: 'lead@vulnops.demo' },
  { label: 'Client Viewer (Read-Only)', role: 'CLIENT', email: 'client@fintrust.demo' },
];

export function LoginGate() {
  const t = useTranslations('auth');
  const { login, verifyMfaLogin } = useAuth();
  const [email, setEmail] = useState('lead@vulnops.demo');
  const [password, setPassword] = useState('DemoPass#2026!');
  const [mfaPendingToken, setMfaPendingToken] = useState<string | null>(null);
  const [totpCode, setTotpCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const isDemoMode = process.env.NEXT_PUBLIC_DEMO_MODE !== 'false';

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mfaPendingToken) {
        await verifyMfaLogin(mfaPendingToken, totpCode.trim());
      } else {
        const res = await login(email, password);
        if (res.mfaRequired && res.mfaPendingToken) {
          setMfaPendingToken(res.mfaPendingToken);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDemoLogin(demoEmail: string) {
    setError(null);
    setSubmitting(true);
    try {
      await login(demoEmail, 'DemoPass#2026!');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Demo login failed');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas p-4">
      <div className="w-full max-w-md rounded-xl border border-border bg-surface p-7 shadow-sm">
        <div className="mb-6 flex items-center gap-3 border-b border-border pb-4">
          <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-brand text-white">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div className="text-start">
            <p className="font-mono-audit text-xs font-semibold uppercase tracking-wider text-brand">
              OWASP Top 10 &amp; CVSS v3.1
            </p>
            <h1 className="font-display text-lg font-bold text-ink-primary">{t('signInTitle')}</h1>
          </div>
        </div>

        {error && (
          <div className="mb-4 rounded-md border border-severity-criticalFg/30 bg-severity-criticalBg px-3 py-2 text-xs font-medium text-severity-criticalFg">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          {!mfaPendingToken ? (
            <>
              <div>
                <label className="mb-1 block text-xs font-semibold text-ink-secondary">
                  {t('email')}
                </label>
                <input
                  type="email"
                  required
                  dir="ltr"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full rounded-md border border-border bg-canvas px-3 py-2 text-sm text-ink-primary focus:border-brand focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-ink-secondary">
                  {t('password')}
                </label>
                <input
                  type="password"
                  required
                  dir="ltr"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="w-full rounded-md border border-border bg-canvas px-3 py-2 text-sm text-ink-primary focus:border-brand focus:outline-none"
                />
              </div>
            </>
          ) : (
            <div>
              <label className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-ink-secondary">
                <Lock className="h-3.5 w-3.5" />
                {t('mfaCode')}
              </label>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                dir="ltr"
                value={totpCode}
                onChange={(e) => setTotpCode(e.target.value)}
                placeholder="123456"
                className="w-full rounded-md border border-border bg-canvas px-3 py-2 text-center font-mono-audit text-lg tracking-widest text-ink-primary focus:border-brand focus:outline-none"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded-md bg-brand px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-brand-hover disabled:opacity-60"
          >
            {mfaPendingToken ? t('verifyMfa') : t('signIn')}
          </button>
        </form>

        {isDemoMode && !mfaPendingToken && (
          <div className="mt-6 border-t border-border pt-4">
            <p className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold text-ink-secondary">
              <UserCheck className="h-3.5 w-3.5 text-brand" />
              {t('demoAccounts')}
            </p>
            <div className="space-y-2">
              {DEMO_ACCOUNTS.map((acc) => (
                <button
                  key={acc.email}
                  type="button"
                  disabled={submitting}
                  onClick={() => handleDemoLogin(acc.email)}
                  className="flex w-full items-center justify-between rounded-md border border-border bg-subtle/60 px-3 py-2 text-start text-xs transition hover:border-brand hover:bg-brand-soft"
                >
                  <div>
                    <div className="font-semibold text-ink-primary">{acc.label}</div>
                    <div className="font-mono-audit text-[11px] text-ink-secondary">{acc.email}</div>
                  </div>
                  <span className="rounded bg-surface px-2 py-0.5 font-mono-audit text-[10px] font-bold text-brand">
                    {acc.role}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
