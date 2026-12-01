import crypto from 'node:crypto';

/**
 * Generates a deterministic, scanner-agnostic fingerprint for finding deduplication
 * across scan imports and existing assessment findings.
 */
export function computeFindingFingerprint(params: {
  title: string;
  cweId?: string | null;
  endpoint: string;
}): string {
  const normalizedTitle = params.title.trim().toLowerCase().replace(/\s+/g, ' ');
  const normalizedCwe = (params.cweId ?? '').trim().toUpperCase();
  const normalizedEndpoint = params.endpoint.trim().toLowerCase().replace(/\/+$/, '');

  return crypto
    .createHash('sha256')
    .update(`${normalizedCwe}|${normalizedTitle}|${normalizedEndpoint}`)
    .digest('hex');
}
