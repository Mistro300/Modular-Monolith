'use client';

import React, { useRef, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  EyeOff,
  FileCode2,
  ImagePlus,
  ListOrdered,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';
import { apiFetch } from '@/lib/api-client';

export type EvidenceBlockType =
  | 'STEPS'
  | 'HTTP_REQUEST'
  | 'HTTP_RESPONSE'
  | 'LOG'
  | 'SCREENSHOT';

export interface EvidenceDraftItem {
  id?: string;
  localId: string;
  type: EvidenceBlockType;
  caption: string;
  contentText: string;
  fileStorageKey?: string | null;
  signedUrl?: string | null;
  exifStripped?: boolean;
  isRedacted?: boolean;
}

const SENSITIVE_HEADER_REGEX = [
  /^(\s*(?:Authorization|Proxy-Authorization)\s*:\s*(?:Bearer|Basic|Token)\s+)(.+)$/gim,
  /^(\s*(?:Cookie|Set-Cookie|X-Api-Key|X-Auth-Token)\s*:\s*)(.+)$/gim,
];

export function PocEvidenceBuilder({
  assessmentId,
  findingId,
  items,
  disabled,
  onChange,
}: {
  assessmentId: string;
  findingId?: string;
  items: EvidenceDraftItem[];
  disabled?: boolean;
  onChange: (next: EvidenceDraftItem[]) => void;
}) {
  const textareaRefs = useRef<Record<string, HTMLTextAreaElement | null>>({});
  const [uploading, setUploading] = useState(false);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [dragActive, setDragActive] = useState(false);

  function addBlock(type: Exclude<EvidenceBlockType, 'SCREENSHOT'>) {
    const defaultCaptions: Record<Exclude<EvidenceBlockType, 'SCREENSHOT'>, string> = {
      STEPS: 'Steps to Reproduce',
      HTTP_REQUEST: 'HTTP Request Sample',
      HTTP_RESPONSE: 'HTTP Response Sample',
      LOG: 'Terminal / Tool Output',
    };
    onChange([
      ...items,
      {
        localId: `ev_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
        type,
        caption: defaultCaptions[type],
        contentText: '',
        isRedacted: false,
      },
    ]);
  }

  function updateItem(localId: string, patch: Partial<EvidenceDraftItem>) {
    onChange(items.map((item) => (item.localId === localId ? { ...item, ...patch } : item)));
  }

  function moveItem(index: number, delta: -1 | 1) {
    const target = index + delta;
    if (target < 0 || target >= items.length) return;
    const copy = [...items];
    const [moved] = copy.splice(index, 1);
    copy.splice(target, 0, moved);
    onChange(copy);
  }

  async function removeItem(item: EvidenceDraftItem) {
    if (findingId && item.id) {
      await apiFetch(
        `/assessments/${assessmentId}/findings/${findingId}/evidences/${item.id}`,
        { method: 'DELETE' },
      ).catch(() => {});
    }
    onChange(items.filter((i) => i.localId !== item.localId));
  }

  /**
   * TRUE REDACTION: Permanently replaces selected substring with literal `[REDACTED]`
   */
  function handleRedactSelection(item: EvidenceDraftItem) {
    const el = textareaRefs.current[item.localId];
    if (!el) return;
    const start = el.selectionStart;
    const end = el.selectionEnd;
    if (start === end) return;

    const updated = `${item.contentText.slice(0, start)}[REDACTED]${item.contentText.slice(end)}`;
    updateItem(item.localId, { contentText: updated, isRedacted: true });
  }

  function handleAutoRedactHeaders(item: EvidenceDraftItem) {
    let text = item.contentText;
    let changed = false;
    for (const rx of SENSITIVE_HEADER_REGEX) {
      const next = text.replace(rx, '$1[REDACTED]');
      if (next !== text) {
        text = next;
        changed = true;
      }
    }
    if (changed) {
      updateItem(item.localId, { contentText: text, isRedacted: true });
    }
  }

  async function handleFileUpload(file: File) {
    setUploadError(null);
    if (!findingId) {
      setUploadError('Save the finding draft first before uploading screenshots to MinIO.');
      return;
    }

    setUploading(true);
    try {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('caption', file.name.replace(/\.[^.]+$/, ''));

      const created = await apiFetch<{
        id: string;
        caption: string;
        fileStorageKey: string;
        signedUrl: string;
        exifStripped: boolean;
      }>(`/assessments/${assessmentId}/findings/${findingId}/evidences/screenshot`, {
        method: 'POST',
        body: formData,
      });

      onChange([
        ...items,
        {
          id: created.id,
          localId: created.id,
          type: 'SCREENSHOT',
          caption: created.caption || file.name,
          contentText: '',
          fileStorageKey: created.fileStorageKey,
          signedUrl: created.signedUrl,
          exifStripped: created.exifStripped,
        },
      ]);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : 'Screenshot upload failed');
    } finally {
      setUploading(false);
    }
  }

  return (
    <div className="space-y-4 rounded-lg border border-border bg-surface p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-2.5">
        <div>
          <h3 className="font-display text-sm font-bold text-ink-primary">
            Structured PoC &amp; Evidence Builder
          </h3>
          <p className="text-xs text-ink-secondary">
            Steps, HTTP logs with True Redaction, and EXIF-stripped screenshots
          </p>
        </div>

        {!disabled && (
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              onClick={() => addBlock('STEPS')}
              className="inline-flex items-center gap-1 rounded border border-border bg-canvas px-2.5 py-1 text-xs font-medium text-ink-primary hover:border-brand"
            >
              <ListOrdered className="h-3.5 w-3.5 text-brand" />+ Steps
            </button>
            <button
              type="button"
              onClick={() => addBlock('HTTP_REQUEST')}
              className="inline-flex items-center gap-1 rounded border border-border bg-canvas px-2.5 py-1 text-xs font-medium text-ink-primary hover:border-brand"
            >
              <FileCode2 className="h-3.5 w-3.5 text-brand" />+ HTTP Request
            </button>
            <button
              type="button"
              onClick={() => addBlock('HTTP_RESPONSE')}
              className="inline-flex items-center gap-1 rounded border border-border bg-canvas px-2.5 py-1 text-xs font-medium text-ink-primary hover:border-brand"
            >
              <FileCode2 className="h-3.5 w-3.5 text-brand" />+ HTTP Response
            </button>
            <button
              type="button"
              onClick={() => addBlock('LOG')}
              className="inline-flex items-center gap-1 rounded border border-border bg-canvas px-2.5 py-1 text-xs font-medium text-ink-primary hover:border-brand"
            >
              <Terminal className="h-3.5 w-3.5 text-brand" />+ Terminal Output
            </button>
          </div>
        )}
      </div>

      {/* Existing Evidence Items */}
      <div className="space-y-3">
        {items.map((item, idx) => {
          const isCodeBlock =
            item.type === 'HTTP_REQUEST' ||
            item.type === 'HTTP_RESPONSE' ||
            item.type === 'LOG';

          return (
            <div
              key={item.localId}
              className="rounded-md border border-border bg-canvas/60 p-3"
            >
              <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="rounded bg-subtle px-2 py-0.5 font-mono-audit text-[10px] font-bold text-ink-secondary">
                    #{idx + 1} · {item.type}
                  </span>
                  {item.isRedacted && (
                    <span className="inline-flex items-center gap-1 rounded bg-doc-tlpAmberBg px-2 py-0.5 text-[10px] font-semibold text-doc-tlpAmberFg">
                      <EyeOff className="h-3 w-3" /> True Redacted
                    </span>
                  )}
                  {item.exifStripped && (
                    <span className="inline-flex items-center gap-1 rounded bg-lifecycle-resolvedBg px-2 py-0.5 text-[10px] font-semibold text-lifecycle-resolvedFg">
                      <CheckCircle2 className="h-3 w-3" /> ✓ EXIF Stripped
                    </span>
                  )}
                </div>

                {!disabled && (
                  <div className="flex items-center gap-1">
                    {isCodeBlock && (
                      <>
                        <button
                          type="button"
                          onClick={() => handleRedactSelection(item)}
                          title="Highlight sensitive text below, then click to permanently replace with [REDACTED]"
                          className="inline-flex items-center gap-1 rounded border border-doc-tlpAmberFg/30 bg-doc-tlpAmberBg px-2 py-1 text-[11px] font-semibold text-doc-tlpAmberFg hover:opacity-90"
                        >
                          <EyeOff className="h-3 w-3" /> Redact Selection
                        </button>
                        <button
                          type="button"
                          onClick={() => handleAutoRedactHeaders(item)}
                          className="inline-flex items-center gap-1 rounded border border-border bg-surface px-2 py-1 text-[11px] font-medium text-ink-secondary hover:border-brand hover:text-ink-primary"
                        >
                          <ShieldCheck className="h-3 w-3" /> Auto-Redact Headers
                        </button>
                      </>
                    )}
                    <button
                      type="button"
                      onClick={() => moveItem(idx, -1)}
                      disabled={idx === 0}
                      className="rounded p-1 text-ink-secondary hover:bg-subtle disabled:opacity-40"
                    >
                      <ArrowUp className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => moveItem(idx, 1)}
                      disabled={idx === items.length - 1}
                      className="rounded p-1 text-ink-secondary hover:bg-subtle disabled:opacity-40"
                    >
                      <ArrowDown className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => removeItem(item)}
                      className="rounded p-1 text-severity-criticalFg hover:bg-severity-criticalBg"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                )}
              </div>

              <input
                type="text"
                disabled={disabled}
                value={item.caption}
                onChange={(e) => updateItem(item.localId, { caption: e.target.value })}
                placeholder="Evidence caption..."
                className="mb-2 w-full rounded border border-border bg-surface px-2.5 py-1 text-xs font-medium text-ink-primary focus:border-brand focus:outline-none"
              />

              {item.type === 'SCREENSHOT' ? (
                <div className="overflow-hidden rounded border border-border bg-surface p-2">
                  {item.signedUrl ? (
                    <img
                      src={item.signedUrl}
                      alt={item.caption}
                      className="max-h-72 rounded object-contain"
                    />
                  ) : (
                    <div className="py-8 text-center font-mono-audit text-xs text-ink-secondary">
                      Stored securely in MinIO: {item.fileStorageKey}
                    </div>
                  )}
                </div>
              ) : (
                <textarea
                  ref={(el) => {
                    textareaRefs.current[item.localId] = el;
                  }}
                  disabled={disabled}
                  rows={isCodeBlock ? 6 : 4}
                  dir={isCodeBlock ? 'ltr' : 'auto'}
                  value={item.contentText}
                  onChange={(e) => updateItem(item.localId, { contentText: e.target.value })}
                  placeholder={
                    isCodeBlock
                      ? 'GET /api/v1/resource HTTP/1.1\nHost: target.example\nAuthorization: Bearer [REDACTED]'
                      : '1. Authenticate with test account...\n2. Navigate to...'
                  }
                  className={`w-full rounded border border-border bg-surface p-2.5 text-xs text-ink-primary focus:border-brand focus:outline-none ${
                    isCodeBlock ? 'font-mono-audit' : ''
                  }`}
                />
              )}
            </div>
          );
        })}
      </div>

      {/* Drag & Drop EXIF-Stripped Screenshot Uploader */}
      {!disabled && (
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDragActive(false);
            const file = e.dataTransfer.files?.[0];
            if (file) handleFileUpload(file);
          }}
          className={`flex flex-col items-center justify-center rounded-lg border-2 border-dashed p-5 text-center transition ${
            dragActive
              ? 'border-brand bg-brand-soft'
              : 'border-border bg-canvas/50 hover:border-brand/60'
          }`}
        >
          <ImagePlus className="mb-2 h-6 w-6 text-brand" />
          <p className="text-xs font-semibold text-ink-primary">
            Drag &amp; drop PoC Screenshot (PNG, JPEG, WebP — max 5 MB)
          </p>
          <p className="mt-0.5 text-[11px] text-ink-secondary">
            Magic-byte verified · EXIF/GPS metadata stripped automatically before MinIO storage
          </p>
          <label className="mt-3 cursor-pointer rounded-md bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover">
            {uploading ? 'Stripping EXIF & Uploading...' : 'Select Screenshot'}
            <input
              type="file"
              accept="image/png,image/jpeg,image/webp"
              className="hidden"
              disabled={uploading}
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleFileUpload(file);
                e.target.value = '';
              }}
            />
          </label>
          {uploadError && (
            <p className="mt-2 text-xs font-medium text-severity-criticalFg">{uploadError}</p>
          )}
        </div>
      )}
    </div>
  );
}
