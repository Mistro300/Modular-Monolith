import { Severity } from '@vulnops/shared-types';

const CWE_TO_OWASP_2021: Record<string, string> = {
  // A01: Broken Access Control
  'CWE-22': 'A01:2021',
  'CWE-284': 'A01:2021',
  'CWE-285': 'A01:2021',
  'CWE-352': 'A01:2021',
  'CWE-639': 'A01:2021',
  // A02: Cryptographic Failures
  'CWE-311': 'A02:2021',
  'CWE-319': 'A02:2021',
  'CWE-326': 'A02:2021',
  'CWE-327': 'A02:2021',
  'CWE-523': 'A02:2021',
  // A03: Injection
  'CWE-78': 'A03:2021',
  'CWE-79': 'A03:2021',
  'CWE-89': 'A03:2021',
  'CWE-94': 'A03:2021',
  // A04: Insecure Design
  'CWE-799': 'A04:2021',
  // A05: Security Misconfiguration
  'CWE-16': 'A05:2021',
  'CWE-200': 'A05:2021',
  'CWE-611': 'A05:2021',
  'CWE-693': 'A05:2021',
  'CWE-1021': 'A05:2021',
  'CWE-1275': 'A05:2021',
  // A06: Vulnerable & Outdated Components
  'CWE-1104': 'A06:2021',
  // A07: Identification & Authentication Failures
  'CWE-287': 'A07:2021',
  'CWE-308': 'A07:2021',
  'CWE-384': 'A07:2021',
  'CWE-614': 'A07:2021',
  // A08: Software & Data Integrity Failures
  'CWE-353': 'A08:2021',
  'CWE-502': 'A08:2021',
  // A09: Security Logging & Monitoring Failures
  'CWE-778': 'A09:2021',
  // A10: SSRF
  'CWE-918': 'A10:2021',
};

export function normalizeCweId(raw: string | number | undefined | null): string | null {
  if (raw === undefined || raw === null) return null;
  const match = /(\d{1,5})/.exec(String(raw));
  if (!match || match[1] === '0') return null;
  return `CWE-${match[1]}`;
}

export function mapCweToOwasp2021(cweId: string | null, fallbackTitle = ''): string {
  if (cweId && CWE_TO_OWASP_2021[cweId]) {
    return CWE_TO_OWASP_2021[cweId];
  }
  const lower = fallbackTitle.toLowerCase();
  if (lower.includes('tls') || lower.includes('ssl') || lower.includes('cipher') || lower.includes('hsts')) {
    return 'A02:2021';
  }
  if (lower.includes('sql') || lower.includes('xss') || lower.includes('injection')) {
    return 'A03:2021';
  }
  if (lower.includes('cookie') || lower.includes('csp') || lower.includes('header') || lower.includes('banner')) {
    return 'A05:2021';
  }
  if (lower.includes('ssrf')) {
    return 'A10:2021';
  }
  return 'A05:2021';
}

export function defaultCvssVectorForSeverity(severity: Severity): string {
  switch (severity) {
    case Severity.CRITICAL:
      return 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'; // 9.8
    case Severity.HIGH:
      return 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'; // 7.5
    case Severity.MEDIUM:
      return 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N'; // 5.9
    case Severity.LOW:
      return 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N'; // 3.1 (LOW)
    case Severity.INFO:
    default:
      return 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'; // 0.0
  }
}
