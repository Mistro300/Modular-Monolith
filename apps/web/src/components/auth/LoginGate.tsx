'use client';

import React, { useState } from 'react';
import {
  Globe,
  Lock,
  Mail,
  Network,
  Shield,
  ShieldCheck,
  UserCheck,
  UserCog,
} from 'lucide-react';
import { useTranslations } from 'next-intl';
import { useAuth } from '@/lib/auth-context';
import { useAppLocale } from '@/lib/intl-provider';

const DEMO_ACCOUNTS = [
  {
    label: 'AppSec Admin',
    role: 'ADMIN',
    email: 'admin@vulnops.demo',
    badgeCls: 'bg-[#4F46E5] text-white',
    iconBg: 'bg-gradient-to-br from-[#4338CA] to-[#312E81] text-indigo-100',
    activeBorder: 'hover:border-indigo-500/60',
    icon: UserCog,
  },
  {
    label: 'Lead Pentester',
    role: 'LEAD',
    email: 'lead@vulnops.demo',
    badgeCls: 'bg-[#0D9488] text-white',
    iconBg: 'bg-gradient-to-br from-[#0F766E] to-[#134E4A] text-cyan-100',
    activeBorder: 'border-teal-600/60 bg-teal-50/40 dark:bg-teal-950/20 hover:border-teal-500',
    icon: UserCheck,
  },
  {
    label: 'Client Viewer (Read-Only)',
    role: 'CLIENT',
    email: 'client@fintrust.demo',
    badgeCls: 'bg-[#64748B] text-white',
    iconBg: 'bg-gradient-to-br from-[#475569] to-[#1E293B] text-amber-200',
    activeBorder: 'hover:border-slate-500/60',
    icon: Shield,
  },
];

export function LoginGate() {
  const t = useTranslations('auth');
  const { locale, setLocale } = useAppLocale();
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
    setEmail(demoEmail);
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
    <div className="grid min-h-screen grid-cols-1 bg-canvas lg:grid-cols-2">
      {/* Start Panel: Clean White Auth Card (Image 1 Right/Start in RTL) */}
      <div className="flex items-center justify-center p-6 sm:p-10">
        <div className="w-full max-w-[440px] rounded-2xl border border-border bg-surface p-7 shadow-card sm:p-8">
          {/* Header Row with Shield Emblem + OWASP Pill + Language Switch */}
          <div className="mb-5 flex items-center justify-between gap-2">
            <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-gradient-to-br from-[#0F1E3A] via-[#133254] to-[#0D9488] text-cyan-300 shadow-[0_8px_22px_-4px_rgba(13,148,136,0.45)]">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div className="flex items-center gap-2">
              <span className="rounded-lg border border-border bg-subtle/80 px-2.5 py-1 font-mono-audit text-[10px] font-bold tracking-wider text-ink-secondary">
                OWASP TOP 10 &amp; CVSS V3.1
              </span>
              <button
                type="button"
                onClick={() => setLocale(locale === 'ar' ? 'en' : 'ar')}
                title="Switch Language"
                className="inline-flex items-center gap-1 rounded-lg border border-border bg-subtle px-2.5 py-1 font-mono-audit text-[11px] font-bold text-ink-primary transition hover:border-brand-accent"
              >
                <Globe className="h-3.5 w-3.5 text-brand-accent" />
                {locale === 'ar' ? 'EN' : 'AR'}
              </button>
            </div>
          </div>

          <h1 className="mb-6 font-display text-2xl font-extrabold text-ink-primary">
            {t('signInTitle')}
          </h1>

          {error && (
            <div className="mb-4 rounded-xl border border-severity-criticalFg/30 bg-severity-criticalBg px-3.5 py-2.5 text-xs font-semibold text-severity-criticalFg">
              {error}
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {!mfaPendingToken ? (
              <>
                <div>
                  <label className="mb-1.5 block text-xs font-bold text-ink-secondary">
                    {t('email')}
                  </label>
                  <div className="relative">
                    <Mail className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-secondary" />
                    <input
                      type="email"
                      required
                      dir="ltr"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      className="w-full rounded-xl border border-border bg-subtle/60 py-2.5 pe-3.5 ps-10 font-mono-audit text-sm text-ink-primary transition focus:border-brand-accent focus:bg-surface focus:outline-none"
                    />
                  </div>
                </div>
                <div>
                  <label className="mb-1.5 block text-xs font-bold text-ink-secondary">
                    {t('password')}
                  </label>
                  <div className="relative">
                    <Lock className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-secondary" />
                    <input
                      type="password"
                      required
                      dir="ltr"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="w-full rounded-xl border border-border bg-subtle/60 py-2.5 pe-3.5 ps-10 font-mono-audit text-sm text-ink-primary transition focus:border-brand-accent focus:bg-surface focus:outline-none"
                    />
                  </div>
                </div>
              </>
            ) : (
              <div>
                <label className="mb-1.5 flex items-center gap-1.5 text-xs font-bold text-ink-secondary">
                  <Lock className="h-3.5 w-3.5 text-brand-accent" />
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
                  className="w-full rounded-xl border border-border bg-subtle/60 px-3 py-3 text-center font-mono-audit text-xl tracking-[0.35em] text-ink-primary focus:border-brand-accent focus:outline-none"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-xl bg-gradient-to-r from-[#091326] via-[#0F2442] to-[#091326] px-4 py-3 text-sm font-bold text-white shadow-[0_10px_24px_-6px_rgba(13,148,136,0.45)] transition hover:brightness-110 disabled:opacity-60"
            >
              {submitting ? '...' : mfaPendingToken ? t('verifyMfa') : t('signIn')}
            </button>
          </form>

          {isDemoMode && !mfaPendingToken && (
            <div className="mt-6 border-t border-border pt-5">
              <p className="mb-3 text-xs font-bold text-ink-primary">
                {t('demoAccounts')}
              </p>
              <div className="space-y-2.5">
                {DEMO_ACCOUNTS.map((acc) => {
                  const Icon = acc.icon;
                  return (
                    <button
                      key={acc.email}
                      type="button"
                      disabled={submitting}
                      onClick={() => handleDemoLogin(acc.email)}
                      className={`flex w-full items-center justify-between gap-3 rounded-xl border border-border bg-surface px-3.5 py-2.5 text-start transition ${acc.activeBorder}`}
                    >
                      <div className="flex items-center gap-3">
                        <span
                          className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl shadow-xs ${acc.iconBg}`}
                        >
                          <Icon className="h-5 w-5" />
                        </span>
                        <div>
                          <div className="font-display text-xs font-bold text-ink-primary">
                            {acc.label}
                          </div>
                          <div className="font-mono-audit text-[11px] text-ink-secondary">
                            {acc.email}
                          </div>
                        </div>
                      </div>
                      <span
                        className={`rounded-full px-3 py-0.5 font-mono-audit text-[10px] font-bold ${acc.badgeCls}`}
                      >
                        {acc.role}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* End Panel: Dark Cyber Node Visual Canvas (Image 1 Left/End Panel) */}
      <div className="cyber-grid-bg relative hidden flex-col items-center justify-center overflow-hidden p-12 lg:flex">
        {/* Subtle Decorative Circuit Lines */}
        <svg
          className="pointer-events-none absolute inset-0 h-full w-full opacity-35"
          viewBox="0 0 600 600"
          fill="none"
        >
          <path
            d="M300 180 L300 245 M300 355 L300 420 M160 300 L240 300 M360 300 L440 300 M180 180 L240 180 L240 245 M420 420 L360 420 L360 355"
            stroke="url(#cyberLine)"
            strokeWidth="1.5"
          />
          <defs>
            <linearGradient id="cyberLine" x1="0" y1="0" x2="600" y2="600">
              <stop offset="0%" stopColor="#6366F1" />
              <stop offset="50%" stopColor="#22D3EE" />
              <stop offset="100%" stopColor="#0D9488" />
            </linearGradient>
          </defs>
        </svg>

        <div className="relative z-10 flex w-full max-w-md flex-col items-center gap-8">
          {/* Top-right CVSS Ring Widget */}
          <div className="self-end rounded-2xl border border-cyan-400/20 bg-[#0D172B]/85 p-5 shadow-[0_0_32px_rgba(34,211,238,0.18)] backdrop-blur-md">
            <div className="relative flex h-24 w-24 items-center justify-center">
              <svg className="h-24 w-24 -rotate-90" viewBox="0 0 100 100">
                <circle
                  cx="50"
                  cy="50"
                  r="40"
                  stroke="rgba(148,163,184,0.18)"
                  strokeWidth="8"
                  fill="none"
                />
                <circle
                  cx="50"
                  cy="50"
                  r="40"
                  stroke="url(#cvssRing)"
                  strokeWidth="8"
                  strokeDasharray="195 251"
                  strokeLinecap="round"
                  fill="none"
                />
                <defs>
                  <linearGradient id="cvssRing" x1="0" y1="0" x2="100" y2="100">
                    <stop offset="0%" stopColor="#22D3EE" />
                    <stop offset="100%" stopColor="#6366F1" />
                  </linearGradient>
                </defs>
              </svg>
              <div className="absolute text-center font-mono-audit">
                <div className="text-xs font-bold text-cyan-200">CVSS</div>
                <div className="text-[11px] font-semibold text-slate-300">v3.1</div>
              </div>
            </div>
          </div>

          {/* Center Glowing Hero Shield Tile */}
          <div className="flex h-36 w-36 items-center justify-center rounded-3xl border border-cyan-400/35 bg-gradient-to-br from-[#0F2440] via-[#123759] to-[#0B172B] shadow-[0_0_65px_rgba(34,211,238,0.35)]">
            <ShieldCheck className="h-16 w-16 text-cyan-300 drop-shadow-[0_0_16px_rgba(34,211,238,0.85)]" />
          </div>

          {/* Bottom-left Network Flow Node Card */}
          <div className="self-start rounded-2xl border border-indigo-400/20 bg-[#0D172B]/85 px-5 py-4 shadow-[0_0_28px_rgba(99,102,241,0.2)] backdrop-blur-md">
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-cyan-500/15 text-cyan-300 ring-1 ring-cyan-400/30">
                <Network className="h-5 w-5" />
              </div>
              <div className="font-mono-audit text-xs text-slate-200">
                <div className="font-bold text-white">Nmap · Burp · ZAP</div>
                <div className="text-[11px] text-cyan-300/80">XXE-Safe &amp; Air-Gapped PDF</div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
