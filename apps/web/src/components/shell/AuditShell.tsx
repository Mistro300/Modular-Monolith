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
  Sun,
  Upload,
} from 'lucide-react';
import { useLocale, useTranslations } from 'next-intl';
import { apiFetch } from '@/lib/api-client';
import { useAuth } from '@/lib/auth-context';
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
  const locale = useLocale();
  const pathname = usePathname();
  const router = useRouter();

  const [collapsed, setCollapsed] = useState(false);
  const [darkMode, setDarkMode] = useState(false);
  const [assessments, setAssessments] = useState<AssessmentSummaryItem[]>([]);
  const [selectedAssessmentId, setSelectedAssessmentId] = useState<string>(
    activeAssessmentId ?? '',
  );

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
    const nextLocale = locale === 'ar' ? 'en' : 'ar';
    document.cookie = `vulnops_locale=${nextLocale}; path=/; max-age=31536000; SameSite=Lax`;
    router.refresh();
  }

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas text-sm text-ink-secondary">
        Loading audit workspace...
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

  return (
    <div className="flex min-h-screen bg-canvas text-ink-primary">
      {/* Collapsible Sidebar (248px / 68px) — Hidden on Print */}
      <aside
        className={`no-print sticky top-0 flex h-screen flex-col border-e border-border bg-surface transition-all duration-200 ${
          collapsed ? 'w-[68px]' : 'w-[248px]'
        }`}
      >
        {/* Brand Header */}
        <div className="flex h-14 items-center justify-between border-b border-border px-3">
          {!collapsed && (
            <Link href="/assessments" className="flex items-center gap-2 overflow-hidden">
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded bg-brand font-mono-audit text-xs font-bold text-white">
                VO
              </span>
              <span className="truncate font-display text-sm font-bold text-ink-primary">
                {t('app.shortName')}
              </span>
            </Link>
          )}
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            aria-label="Toggle Sidebar"
            className="ms-auto rounded p-1.5 text-ink-secondary hover:bg-subtle hover:text-ink-primary"
          >
            <ChevronLeft
              className={`h-4 w-4 transition-transform rtl:rotate-180 ${
                collapsed ? 'rotate-180 rtl:rotate-0' : ''
              }`}
            />
          </button>
        </div>

        {/* Assessment Switcher */}
        {!collapsed && assessments.length > 0 && (
          <div className="border-b border-border p-3">
            <label className="mb-1 block text-[11px] font-semibold uppercase tracking-wide text-ink-secondary">
              {locale === 'ar' ? 'المشروع النشط' : 'Active Assessment'}
            </label>
            <select
              value={currentId}
              onChange={(e) => {
                setSelectedAssessmentId(e.target.value);
                router.push(`/assessments/${e.target.value}/findings`);
              }}
              className="w-full rounded-md border border-border bg-canvas px-2.5 py-1.5 text-xs font-medium text-ink-primary focus:border-brand focus:outline-none"
            >
              {assessments.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.organization.name} — {a.title.slice(0, 28)}
                </option>
              ))}
            </select>
          </div>
        )}

        {/* Navigation Links */}
        <nav className="flex-1 space-y-1 overflow-y-auto p-2">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = pathname === item.href;
            return (
              <Link
                key={`${item.label}-${item.href}`}
                href={item.href}
                className={`flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition ${
                  active
                    ? 'bg-brand-soft text-brand font-semibold'
                    : 'text-ink-secondary hover:bg-subtle hover:text-ink-primary'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                {!collapsed && <span className="flex-1 truncate text-start">{item.label}</span>}
              </Link>
            );
          })}
        </nav>

        {/* Bottom Workspace Controls */}
        <div className="space-y-1.5 border-t border-border p-2.5">
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              onClick={toggleLocale}
              title="Switch RTL / LTR Language"
              className="flex flex-1 items-center justify-center gap-1.5 rounded-md border border-border bg-canvas px-2 py-1.5 text-xs font-medium text-ink-secondary hover:border-brand hover:text-ink-primary"
            >
              <Globe className="h-3.5 w-3.5" />
              {!collapsed && <span>{locale === 'ar' ? 'EN' : 'العربية'}</span>}
            </button>
            <button
              type="button"
              onClick={toggleDarkMode}
              title="Toggle Pentester Dark Mode"
              className="flex flex-1 items-center justify-center gap-1.5 rounded-md border border-border bg-canvas px-2 py-1.5 text-xs font-medium text-ink-secondary hover:border-brand hover:text-ink-primary"
            >
              {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              {!collapsed && <span>{darkMode ? 'Light' : 'Dark'}</span>}
            </button>
          </div>

          {!collapsed && (
            <div className="rounded-md bg-subtle/70 px-2.5 py-2 text-start">
              <div className="truncate text-xs font-semibold text-ink-primary">{user.fullName}</div>
              <div className="flex items-center justify-between text-[11px] text-ink-secondary">
                <span className="font-mono-audit">{user.role}</span>
                <button
                  type="button"
                  onClick={() => logout()}
                  className="inline-flex items-center gap-1 text-severity-criticalFg hover:underline"
                >
                  <LogOut className="h-3 w-3" />
                  {t('app.logout')}
                </button>
              </div>
            </div>
          )}
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Subtle Client Read-Only Banner */}
        {isClientViewer && (
          <div className="no-print flex items-center gap-2 border-b border-brand/20 bg-brand-soft px-6 py-2 text-xs font-medium text-brand">
            <Eye className="h-4 w-4 shrink-0" />
            <span>{t('app.clientReadOnlyBanner')}</span>
          </div>
        )}
        <main className="flex-1 p-6">{children}</main>
      </div>
    </div>
  );
}
