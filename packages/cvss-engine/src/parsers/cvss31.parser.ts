import { Cvss31Metrics } from '../types';

const ALLOWED_VALUES: Record<keyof Cvss31Metrics, readonly string[]> = {
  AV: ['N', 'A', 'L', 'P'],
  AC: ['L', 'H'],
  PR: ['N', 'L', 'H'],
  UI: ['N', 'R'],
  S: ['U', 'C'],
  C: ['N', 'L', 'H'],
  I: ['N', 'L', 'H'],
  A: ['N', 'L', 'H'],
  E: ['X', 'U', 'P', 'F', 'H'],
  RL: ['X', 'O', 'T', 'W', 'U'],
  RC: ['X', 'U', 'R', 'C'],
  CR: ['X', 'L', 'M', 'H'],
  IR: ['X', 'L', 'M', 'H'],
  AR: ['X', 'L', 'M', 'H'],
  MAV: ['X', 'N', 'A', 'L', 'P'],
  MAC: ['X', 'L', 'H'],
  MPR: ['X', 'N', 'L', 'H'],
  MUI: ['X', 'N', 'R'],
  MS: ['X', 'U', 'C'],
  MC: ['X', 'N', 'L', 'H'],
  MI: ['X', 'N', 'L', 'H'],
  MA: ['X', 'N', 'L', 'H'],
};

const REQUIRED_BASE_KEYS: readonly (keyof Cvss31Metrics)[] = [
  'AV',
  'AC',
  'PR',
  'UI',
  'S',
  'C',
  'I',
  'A',
];

const CANONICAL_ORDER: readonly (keyof Cvss31Metrics)[] = [
  'AV',
  'AC',
  'PR',
  'UI',
  'S',
  'C',
  'I',
  'A',
  'E',
  'RL',
  'RC',
  'CR',
  'IR',
  'AR',
  'MAV',
  'MAC',
  'MPR',
  'MUI',
  'MS',
  'MC',
  'MI',
  'MA',
];

export class CvssVectorError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CvssVectorError';
  }
}

export function parseCvss31Vector(vectorString: string): Cvss31Metrics {
  if (typeof vectorString !== 'string' || !vectorString.trim()) {
    throw new CvssVectorError('CVSS vector string must be a non-empty string');
  }

  const trimmed = vectorString.trim();
  const segments = trimmed.split('/');
  if (segments[0] !== 'CVSS:3.1') {
    throw new CvssVectorError(`Unsupported or missing CVSS prefix: "${segments[0]}" (expected "CVSS:3.1")`);
  }

  const parsed: Record<string, string> = {};
  for (let i = 1; i < segments.length; i++) {
    const seg = segments[i];
    const [key, val, ...extra] = seg.split(':');
    if (!key || !val || extra.length > 0) {
      throw new CvssVectorError(`Malformed metric segment: "${seg}"`);
    }
    if (!(key in ALLOWED_VALUES)) {
      throw new CvssVectorError(`Unknown CVSS v3.1 metric key: "${key}"`);
    }
    if (key in parsed) {
      throw new CvssVectorError(`Duplicate CVSS v3.1 metric key: "${key}"`);
    }
    const allowed = ALLOWED_VALUES[key as keyof Cvss31Metrics];
    if (!allowed.includes(val)) {
      throw new CvssVectorError(`Invalid value "${val}" for metric "${key}"`);
    }
    parsed[key] = val;
  }

  for (const reqKey of REQUIRED_BASE_KEYS) {
    if (!(reqKey in parsed)) {
      throw new CvssVectorError(`Missing required CVSS v3.1 base metric: "${reqKey}"`);
    }
  }

  return parsed as unknown as Cvss31Metrics;
}

export function serializeCvss31Metrics(metrics: Cvss31Metrics): string {
  const parts: string[] = ['CVSS:3.1'];
  for (const key of CANONICAL_ORDER) {
    const val = metrics[key];
    if (!val) continue;
    const isBase = REQUIRED_BASE_KEYS.includes(key);
    if (!isBase && val === 'X') continue;
    if (!ALLOWED_VALUES[key].includes(val)) {
      throw new CvssVectorError(`Invalid value "${val}" for metric "${key}"`);
    }
    parts.push(`${key}:${val}`);
  }
  return parts.join('/');
}
