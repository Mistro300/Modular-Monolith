'use client';

import React, { useEffect, useState } from 'react';
import { BookOpen, Search } from 'lucide-react';
import { OWASP_TOP_10_2021 } from '@vulnops/shared-types';
import { AuditShell } from '@/components/shell/AuditShell';
import { SeverityBadge } from '@/components/ui/Badges';
import { apiFetch } from '@/lib/api-client';

interface TemplateRow {
  id: string;
  slug: string;
  title: string;
  titleAr?: string | null;
  owaspCategory: string;
  cweId: string;
  defaultCvssVector: string;
  defaultSeverity: string;
  descriptionTpl: string;
  remediationTpl: string;
}

function TemplatesLibraryContent() {
  const [templates, setTemplates] = useState<TemplateRow[]>([]);
  const [owaspCategory, setOwaspCategory] = useState('');
  const [search, setSearch] = useState('');

  useEffect(() => {
    const params = new URLSearchParams();
    if (owaspCategory) params.set('owaspCategory', owaspCategory);
    if (search.trim()) params.set('search', search.trim());
    apiFetch<TemplateRow[]>(`/templates?${params.toString()}`)
      .then(setTemplates)
      .catch(() => setTemplates([]));
  }, [owaspCategory, search]);

  return (
    <div className="mx-auto max-w-6xl space-y-5">
      <div className="border-b border-border pb-4">
        <p className="font-mono-audit text-xs font-semibold uppercase tracking-wider text-brand">
          Knowledge Base
        </p>
        <h1 className="font-display text-2xl font-bold text-ink-primary">
          OWASP Top 10:2021 Vulnerability Templates
        </h1>
      </div>

      <div className="grid grid-cols-1 gap-3 rounded-lg border border-border bg-surface p-3 md:grid-cols-3">
        <div className="relative md:col-span-2">
          <Search className="pointer-events-none absolute start-2.5 top-2.5 h-4 w-4 text-ink-secondary" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by title, CWE, or OWASP category..."
            className="w-full rounded-md border border-border bg-canvas py-1.5 pe-3 ps-8 text-xs text-ink-primary"
          />
        </div>
        <select
          value={owaspCategory}
          onChange={(e) => setOwaspCategory(e.target.value)}
          className="rounded-md border border-border bg-canvas px-3 py-1.5 text-xs text-ink-primary"
        >
          <option value="">All OWASP Categories</option>
          {OWASP_TOP_10_2021.map((c) => (
            <option key={c.code} value={c.code}>
              {c.code} — {c.nameEn}
            </option>
          ))}
        </select>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        {templates.map((tpl) => (
          <div
            key={tpl.id}
            className="space-y-2.5 rounded-lg border border-border bg-surface p-4 shadow-xs"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="flex items-center gap-1.5 font-mono-audit text-[11px] font-bold text-brand">
                  <BookOpen className="h-3.5 w-3.5" />
                  {tpl.owaspCategory} · {tpl.cweId}
                </div>
                <h2 className="mt-1 font-display text-sm font-bold text-ink-primary">
                  {tpl.title}
                </h2>
                {tpl.titleAr && (
                  <p className="text-xs text-ink-secondary">{tpl.titleAr}</p>
                )}
              </div>
              <SeverityBadge severity={tpl.defaultSeverity} />
            </div>

            <div className="rounded bg-subtle/60 px-2.5 py-1 font-mono-audit text-[11px] text-ink-secondary">
              {tpl.defaultCvssVector}
            </div>

            <p className="text-xs text-ink-primary">{tpl.descriptionTpl}</p>
            <div className="border-t border-border pt-2 text-xs text-ink-secondary">
              <strong className="text-ink-primary">Remediation:</strong> {tpl.remediationTpl}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function TemplatesPage() {
  return (
    <AuditShell>
      <TemplatesLibraryContent />
    </AuditShell>
  );
}
