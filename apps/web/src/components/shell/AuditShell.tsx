'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter } from 'next/navigation';
import {
  BookOpen,
  ChevronLeft,
  Eye,
  FileBarChart2,
  FolderKanban,
  Globe,
  LayoutDashboard,
  LogOut,
  Moon,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Upload,
} from 'lucide-react';
import { useTranslations } from 'next-intl';
import { apiFetch } from '@/lib/api-client';
import { useAuth } from '@/lib/auth-context';
import { useAppLocale } from '@/lib/intl-provider';
import { LoginGate } from '../auth/LoginGate';

interface AssessmentSummaryItem {
  id: string;
  title: string;
  organization: { name: string };
}

export function AuditShell({
  children,
  activeAssessmentId,
}: {
  children: React.ReactNode;
  activeAssessmentId?: string;
}) {
  const { user, loading, isClientViewer, logout } = useAuth();
  const t = useTranslations();
  const { locale, setLocale } = useAppLocale();
  const pathname = usePathname();
  const router = useRouter();

  const [collapsed, setCollapsed] = useState(false);
  const [darkMode, setDarkMode] = useState(false);
  const [assessments, setAssessments] = useState<AssessmentSummaryItem[]>([]);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string>(
    activeAssessmentId ?? '',
  );

  useEffect(() => {
    if (typeof document !== 'undefined') {
      setDarkMode(document.documentElement.classList.contains('dark'));
    }
  }, []);

  useEffect(() => {
    if (activeAssessmentId) {
      setSelectedAssessmentId(activeAssessmentId);
    }
  }, [activeAssessmentId]);

  useEffect(() => {
    if (!user) return;
    apiFetch<AssessmentSummaryItem[]>('/assessments')
      .then((list) => {
        setAssessments(list);
        if (!activeAssessmentId && list.length > 0 && !selectedAssessmentId) {
          setSelectedAssessmentId(list[0].id);
        }
      })
      .catch(() => {});
  }, [user, activeAssessmentId, selectedAssessmentId]);

  function toggleDarkMode() {
    const next = !darkMode;
    setDarkMode(next);
    document.documentElement.classList.toggle('dark', next);
  }

  function toggleLocale() {
    setLocale(locale === 'ar' ? 'en' : 'ar');
  }

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-sm text-ink-secondary">
        {locale === 'ar'
          ? 'جاري تحميل مساحة عمل VulnOps Audit...'
          : 'Loading VulnOps Audit workspace...'}
      </div>
    );
  }

  if (!user) {
    return <LoginGate />;
  }

  const currentId = selectedAssessmentId || assessments[0]?.id || 'asmt_demo_fintrust_q4';

  const navItems = [
    {
      href: `/assessments/${currentId}/dashboard`,
      label: t('nav.dashboard'),
      icon: LayoutDashboard,
      visible: true,
    },
    {
      href: `/assessments`,
      label: t('nav.assessments'),
      icon: FolderKanban,
      visible: true,
    },
    {
      href: `/assessments/${currentId}/findings`,
      label: t('nav.findings'),
      icon: ShieldAlert,
      visible: true,
    },
    {
      href: `/assessments/${currentId}/import`,
      label: t('nav.scanImport'),
      icon: Upload,
      visible: !isClientViewer,
    },
    {
      href: `/templates`,
      label: t('nav.templates'),
      icon: BookOpen,
      visible: !isClientViewer,
    },
    {
      href: `/assessments/${currentId}/report`,
      label: t('nav.reports'),
      icon: FileBarChart2,
      visible: true,
    },
  ].filter((item) => item.visible);

  const initials = user.fullName
    .split(' ')
    .slice(0, 2)
    .map((p) => p[0])
    .join('')
    .toUpperCase();

  return (
    <div className="flex min-h-screen bg-canvas text-ink-primary">
      {/* Persistent Dark Executive Sidebar (Images 2–10) — Hidden on Print */}
      <aside
        className={`no-print sticky top-0 flex h-screen flex-col border-e border-sidebar-border bg-sidebar-bg text-slate-200 transition-all duration-200 ${
          collapsed ? 'w-[72px]' : 'w-[256px]'
        }`}
      >
        {/* Glowing Shield Brand Header */}
        <div className="flex h-16 items-center justify-between border-b border-sidebar-border px-3.5">
          {!collapsed && (
            <Link href={`/assessments/${currentId}/dashboard`} className="flex items-center gap-2.5 overflow-hidden">
              <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 via-sky-500 to-blue-700 text-white shadow-[0_0_18px_rgba(34,211,238,0.45)]">
                <ShieldCheck className="h-5 w-5" />
              </span>
              <div className="truncate">
                <div className="font-display text-sm font-extrabold tracking-tight text-white">
                  VulnOps
                </div>
                <div className="font-display text-[11px] font-medium text-cyan-300/90">
                  Audit Platform
                </div>
              </div>
            </Link>
          )}
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            aria-label="Toggle Sidebar"
            className="ms-auto rounded-lg p-1.5 text-slate-400 transition hover:bg-sidebar-surface hover:text-cyan-300"
          >
            <ChevronLeft
              className={`h-4 w-4 transition-transform rtl:rotate-180 ${
                collapsed ? 'rotate-180 rtl:rotate-0' : ''
              }`}
            />
          </button>
        </div>

        {/* Dark Assessment Switcher */}
        {!collapsed && assessments.length > 0 && (
          <div className="border-b border-sidebar-border p-3.5">
            <label className="mb-1.5 block text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              {locale === 'ar' ? 'المشروع النشط' : 'Active Project'}
            </label>
            <select
              value={currentId}
              onChange={(e) => {
                setSelectedAssessmentId(e.target.value);
                router.push(`/assessments/${e.target.value}/dashboard`);
              }}
              className="w-full rounded-xl border border-sidebar-border bg-sidebar-surface px-3 py-2 text-xs font-medium text-slate-100 focus:border-cyan-400 focus:outline-none"
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.organization.name} — {a.title.slice(0, 24)}
                </option>
              ))}
            </select>
          </div>
        )}

        {/* Navigation Links with Glowing Cyan Active Pill */}
        <nav className="flex-1 space-y-1.5 overflow-y-auto px-3 py-4">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active =
              pathname === item.href ||
              (item.href !== '/assessments' && pathname.startsWith(item.href));
            return (
              <Link
                key={`${item.label}-${item.href}`}
                href={item.href}
                className={`group flex items-center gap-3 rounded-xl px-3 py-2.5 text-xs font-semibold transition-all ${
                  active
                    ? 'bg-gradient-to-r from-cyan-500/20 via-teal-500/15 to-blue-600/20 text-white ring-1 ring-cyan-400/50 shadow-[0_0_20px_-4px_rgba(34,211,238,0.35)]'
                    : 'text-slate-300/80 hover:bg-sidebar-surface hover:text-white'
                }`}
              >
                <span
                  className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg transition ${
                    active
                      ? 'bg-cyan-400/20 text-cyan-300'
                      : 'bg-sidebar-surface/80 text-slate-400 group-hover:text-cyan-300'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                </span>
                {!collapsed && <span className="flex-1 truncate text-start">{item.label}</span>}
              </Link>
            );
          })}
        </nav>

        {/* Bottom Dark/Light Switch, Language Toggle & Profile Card */}
        <div className="space-y-2.5 border-t border-sidebar-border p-3">
          {/* Dark Mode Pill Switch (Image 9 style) */}
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={toggleDarkMode}
              className="flex flex-1 items-center justify-between rounded-xl border border-sidebar-border bg-sidebar-surface px-2.5 py-2 text-[11px] font-semibold text-slate-200 transition hover:border-cyan-400/50"
            >
              <span className="inline-flex items-center gap-1.5">
                {darkMode ? (
                  <Moon className="h-3.5 w-3.5 text-cyan-300" />
                ) : (
                  <Sun className="h-3.5 w-3.5 text-amber-400" />
                )}
                {!collapsed && (
                  <span>{darkMode ? (locale === 'ar' ? 'الوضع الداكن' : 'Dark') : (locale === 'ar' ? 'الوضع الفاتح' : 'Light')}</span>
                )}
              </span>
              {!collapsed && (
                <span
                  className={`flex h-4 w-7 items-center rounded-full p-0.5 transition ${
                    darkMode ? 'bg-cyan-500 justify-end' : 'bg-slate-600 justify-start'
                  }`}
                >
                  <span className="h-3 w-3 rounded-full bg-white" />
                </span>
              )}
            </button>

            <button
              type="button"
              onClick={toggleLocale}
              title="Switch RTL / LTR"
              className="flex items-center justify-center gap-1 rounded-xl border border-sidebar-border bg-sidebar-surface px-2.5 py-2 font-mono-audit text-[11px] font-bold text-cyan-300 hover:border-cyan-400/50"
            >
              <Globe className="h-3.5 w-3.5" />
              {!collapsed && <span>{locale === 'ar' ? 'EN' : 'AR'}</span>}
            </button>
          </div>

          {!collapsed && (
            <div className="flex items-center gap-2.5 rounded-xl border border-sidebar-border bg-sidebar-surface/90 p-2.5">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-gradient-to-br from-teal-400 to-blue-600 font-display text-xs font-bold text-white ring-2 ring-cyan-400/30">
                {initials}
              </div>
              <div className="min-w-0 flex-1 text-start">
                <div className="truncate text-xs font-bold text-white">{user.fullName}</div>
                <div className="mt-0.5 flex items-center justify-between gap-1">
                  <span className="rounded-md bg-teal-500/20 px-1.5 py-0.5 font-mono-audit text-[10px] font-bold text-teal-300">
                    {user.role}
                  </span>
                  <button
                    type="button"
                    onClick={() => logout()}
                    title={t('app.logout')}
                    className="inline-flex items-center gap-1 text-[11px] text-rose-400 hover:text-rose-300"
                  >
                    <LogOut className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {isClientViewer && (
          <div className="no-print flex items-center gap-2 border-b border-cyan-500/25 bg-cyan-500/10 px-6 py-2 text-xs font-semibold text-brand dark:text-cyan-300">
            <Eye className="h-4 w-4 shrink-0" />
            <span>{t('app.clientReadOnlyBanner')}</span>
          </div>
        )}
        <main className="flex-1 p-5 lg:p-7">{children}</main>
      </div>
    </div>
  );
}
