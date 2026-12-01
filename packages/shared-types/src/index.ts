export enum GlobalRole {
  ADMIN = 'ADMIN',
  LEAD = 'LEAD',
  PENTESTER = 'PENTESTER',
  CLIENT = 'CLIENT',
}

export enum ProjectRole {
  LEAD_PENTESTER = 'LEAD_PENTESTER',
  PENTESTER = 'PENTESTER',
  REVIEWER = 'REVIEWER',
  CLIENT_VIEWER = 'CLIENT_VIEWER',
}

export enum Severity {
  INFO = 'INFO',
  LOW = 'LOW',
  MEDIUM = 'MEDIUM',
  HIGH = 'HIGH',
  CRITICAL = 'CRITICAL',
}

export enum FindingStatus {
  DRAFT = 'DRAFT',
  CONFIRMED = 'CONFIRMED',
  IN_REMEDIATION = 'IN_REMEDIATION',
  RETEST_REQUESTED = 'RETEST_REQUESTED',
  RESOLVED = 'RESOLVED',
  ACCEPTED_RISK = 'ACCEPTED_RISK',
}

export enum RemediationHorizon {
  IMMEDIATE_24_72H = 'IMMEDIATE_24_72H',
  SHORT_TERM = 'SHORT_TERM',
  LONG_TERM = 'LONG_TERM',
}

export enum ClassificationLevel {
  CONFIDENTIAL = 'CONFIDENTIAL',
  TLP_AMBER = 'TLP_AMBER',
  TLP_GREEN = 'TLP_GREEN',
  TLP_CLEAR = 'TLP_CLEAR',
}

export enum ScanSourceTool {
  NMAP = 'NMAP',
  BURP = 'BURP',
  OWASP_ZAP = 'OWASP_ZAP',
}

export enum StagingTriageStatus {
  NEW = 'NEW',
  DUPLICATE = 'DUPLICATE',
  FALSE_POSITIVE = 'FALSE_POSITIVE',
  IMPORTED = 'IMPORTED',
}

export interface OwaspCategoryDefinition {
  code: string;
  version: '2021' | '2025';
  nameEn: string;
  nameAr: string;
}

export const OWASP_TOP_10_2021: readonly OwaspCategoryDefinition[] = [
  { code: 'A01:2021', version: '2021', nameEn: 'Broken Access Control', nameAr: 'ضعف التحكم في الوصول' },
  { code: 'A02:2021', version: '2021', nameEn: 'Cryptographic Failures', nameAr: 'إخفاقات التشفير' },
  { code: 'A03:2021', version: '2021', nameEn: 'Injection', nameAr: 'الحقن (Injection)' },
  { code: 'A04:2021', version: '2021', nameEn: 'Insecure Design', nameAr: 'التصميم غير الآمن' },
  { code: 'A05:2021', version: '2021', nameEn: 'Security Misconfiguration', nameAr: 'سوء التهيئة الأمنية' },
  { code: 'A06:2021', version: '2021', nameEn: 'Vulnerable and Outdated Components', nameAr: 'المكونات الضعيفة والقديمة' },
  { code: 'A07:2021', version: '2021', nameEn: 'Identification and Authentication Failures', nameAr: 'إخفاقات الهوية والمصادقة' },
  { code: 'A08:2021', version: '2021', nameEn: 'Software and Data Integrity Failures', nameAr: 'إخفاقات سلامة البرمجيات والبيانات' },
  { code: 'A09:2021', version: '2021', nameEn: 'Security Logging and Monitoring Failures', nameAr: 'قصور التسجيل والمراقبة الأمنية' },
  { code: 'A10:2021', version: '2021', nameEn: 'Server-Side Request Forgery (SSRF)', nameAr: 'تزوير الطلبات من جانب الخادم (SSRF)' },
] as const;

export interface AuthUserProfile {
  id: string;
  email: string;
  fullName: string;
  role: GlobalRole;
  organizationId: string | null;
  mfaEnabled: boolean;
}
