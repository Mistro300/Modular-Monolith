import { XMLParser } from 'fast-xml-parser';

export const MAX_SCAN_FILE_BYTES = 10 * 1024 * 1024; // 10 MB

export class XmlSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'XmlSecurityError';
  }
}

/**
 * Defense-in-depth XML guard blocking XXE (CWE-611) and Billion Laughs / XML Bombs (CWE-776).
 * Rejects any DTD / ENTITY declarations at the raw byte/string level BEFORE XML parsing.
 */
export function assertSafeXmlInput(rawXml: string): void {
  if (typeof rawXml !== 'string' || rawXml.trim().length === 0) {
    throw new XmlSecurityError('Scan file content is empty');
  }

  const byteLen = Buffer.byteLength(rawXml, 'utf8');
  if (byteLen > MAX_SCAN_FILE_BYTES) {
    throw new XmlSecurityError(`Scan file exceeds maximum size of ${MAX_SCAN_FILE_BYTES / (1024 * 1024)} MB`);
  }

  if (/<!\s*DOCTYPE\b/i.test(rawXml) || /<!\s*ENTITY\b/i.test(rawXml)) {
    throw new XmlSecurityError(
      'XML security policy violation: DOCTYPE and ENTITY declarations are strictly forbidden (XXE/XML Bomb protection)',
    );
  }
}

export function parseXmlSafely<T = Record<string, unknown>>(rawXml: string): T {
  assertSafeXmlInput(rawXml);

  const parser = new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    processEntities: false,
    allowBooleanAttributes: true,
    parseTagValue: false,
    trimValues: true,
  });

  try {
    return parser.parse(rawXml) as T;
  } catch (err) {
    throw new XmlSecurityError(
      `Malformed XML document: ${err instanceof Error ? err.message : 'parse error'}`,
    );
  }
}

export function stripHtmlTags(input: string | undefined | null): string {
  if (!input) return '';
  return String(input)
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/p>/gi, '\n')
    .replace(/<[^>]+>/g, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .trim();
}
