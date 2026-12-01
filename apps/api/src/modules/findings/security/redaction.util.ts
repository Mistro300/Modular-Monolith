import DOMPurify from 'isomorphic-dompurify';

export interface RedactionRange {
  start: number;
  end: number;
}

const SENSITIVE_HEADER_PATTERNS: Array<{ pattern: RegExp; replacement: string }> = [
  {
    pattern: /(\b(?:Authorization|Proxy-Authorization)\s*:\s*(?:Bearer|Basic|Token)\s+)([^\r\n"']+)/gim,
    replacement: '$1[REDACTED]',
  },
  {
    pattern: /(\b(?:Cookie|Set-Cookie|X-Api-Key|X-Auth-Token)\s*:\s*)([^\r\n"']+)/gim,
    replacement: '$1[REDACTED]',
  },
];

/**
 * True Redaction + DOMPurify Sanitization:
 * Permanently replaces sensitive substrings with literal `[REDACTED]` before DB persistence
 * and snapshot freezing — NEVER relies on visual CSS blurring/masking.
 */
export function applyTrueRedaction(
  rawText: string,
  options: { ranges?: RedactionRange[]; autoRedactHeaders?: boolean } = {},
): { text: string; isRedacted: boolean } {
  let result = rawText;
  let redacted = result.includes('[REDACTED]');

  if (options.ranges && options.ranges.length > 0) {
    // Apply ranges from highest index to lowest so offsets stay stable
    const sorted = [...options.ranges]
      .filter((r) => Number.isInteger(r.start) && Number.isInteger(r.end) && r.end > r.start)
      .sort((a, b) => b.start - a.start);

    for (const r of sorted) {
      const start = Math.max(0, Math.min(r.start, result.length));
      const end = Math.max(start, Math.min(r.end, result.length));
      if (end > start) {
        result = `${result.slice(0, start)}[REDACTED]${result.slice(end)}`;
        redacted = true;
      }
    }
  }

  if (options.autoRedactHeaders) {
    for (const { pattern, replacement } of SENSITIVE_HEADER_PATTERNS) {
      const next = result.replace(pattern, replacement);
      if (next !== result) {
        result = next;
        redacted = true;
      }
    }
  }

  // Strip any active HTML/script vectors while keeping raw HTTP/Markdown text intact
  const sanitized = DOMPurify.sanitize(result, {
    ALLOWED_TAGS: [],
    ALLOWED_ATTR: [],
    KEEP_CONTENT: true,
  });

  return { text: sanitized, isRedacted: redacted };
}

export function sanitizeRichMarkdown(input: string): string {
  return DOMPurify.sanitize(input, {
    ALLOWED_TAGS: [],
    ALLOWED_ATTR: [],
    KEEP_CONTENT: true,
  });
}
