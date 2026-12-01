import crypto from 'node:crypto';
import {
  AssessmentMethodology,
  AssessmentStatus,
  AssetCriticality,
  AssetType,
  ClassificationLevel,
  CvssVersion,
  EvidenceType,
  FindingStatus,
  GlobalRole,
  PrismaClient,
  ProjectRole,
  RemediationHorizon,
  ReportType,
  RetestStatus,
  Severity,
} from '@prisma/client';

const prisma = new PrismaClient();

/**
 * OWASP-aligned scrypt password hashing (matches PasswordService in apps/api)
 */
function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `scrypt$16384$8$1$${salt}$${derived}`;
}

function sha256(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

const OWASP_TEMPLATES = [
  {
    slug: 'broken-object-level-authorization',
    title: 'Broken Object-Level Authorization (BOLA / IDOR)',
    titleAr: 'ضعف التحقق من صلاحية الوصول على مستوى الكائن (BOLA / IDOR)',
    owaspCategory: 'A01:2021',
    cweId: 'CWE-639',
    defaultCvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
    defaultSeverity: Severity.HIGH,
    remediationHorizon: RemediationHorizon.IMMEDIATE_24_72H,
    descriptionTpl:
      'API endpoints rely on client-supplied resource identifiers without enforcing server-side ownership checks against the authenticated principal.',
    businessImpactTpl:
      'Unauthorized users may view or modify records belonging to other accounts, resulting in data exposure and regulatory compliance violations.',
    remediationTpl:
      'Enforce centralized object-level authorization checks on every data access query using the authenticated session context, and adopt unpredictable opaque identifiers (UUID/CUID).',
    referencesJson: [
      'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
      'https://cwe.mitre.org/data/definitions/639.html',
    ],
  },
  {
    slug: 'weak-tls-cryptographic-configuration',
    title: 'Deprecated TLS Protocol & Weak Cipher Suites Enabled',
    titleAr: 'تفعيل إصدارات TLS قديمة وخوارزميات تشفير ضعيفة',
    owaspCategory: 'A02:2021',
    cweId: 'CWE-327',
    defaultCvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
    defaultSeverity: Severity.MEDIUM,
    remediationHorizon: RemediationHorizon.SHORT_TERM,
    descriptionTpl:
      'The edge gateway negotiates legacy TLS 1.0/1.1 protocols or non-forward-secret cipher suites on externally exposed HTTPS endpoints.',
    businessImpactTpl:
      'Transport confidentiality can be degraded by network-level downgrade scenarios, violating PCI-DSS and modern cryptographic baselines.',
    remediationTpl:
      'Disable TLS 1.0 and TLS 1.1, enforce TLS 1.2+ with AEAD cipher suites (ECDHE-AES-GCM / ChaCha20-Poly1305), and enable HSTS with preload.',
    referencesJson: [
      'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
      'https://cwe.mitre.org/data/definitions/327.html',
    ],
  },
  {
    slug: 'improper-input-neutralization-query',
    title: 'Improper Neutralization of Special Elements in Data Queries',
    titleAr: 'عدم تحييد المدخلات في استعلامات قاعدة البيانات',
    owaspCategory: 'A03:2021',
    cweId: 'CWE-89',
    defaultCvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    defaultSeverity: Severity.CRITICAL,
    remediationHorizon: RemediationHorizon.IMMEDIATE_24_72H,
    descriptionTpl:
      'User-supplied filter parameters are concatenated directly into structured database statements instead of using parameterized bindings.',
    businessImpactTpl:
      'Compromise of database confidentiality, integrity, and availability across core business tables.',
    remediationTpl:
      'Use strictly parameterized queries via an ORM (e.g., Prisma) or prepared statements, validate allowlisted sort/filter fields, and apply least-privilege database roles.',
    referencesJson: [
      'https://owasp.org/Top10/A03_2021-Injection/',
      'https://cwe.mitre.org/data/definitions/89.html',
    ],
  },
  {
    slug: 'missing-business-flow-rate-limiting',
    title: 'Missing Anti-Automation & Rate Limiting on Sensitive Workflows',
    titleAr: 'غياب حدود المعدل والحماية من الأتمتة في المسارات الحساسة',
    owaspCategory: 'A04:2021',
    cweId: 'CWE-799',
    defaultCvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L',
    defaultSeverity: Severity.MEDIUM,
    remediationHorizon: RemediationHorizon.SHORT_TERM,
    descriptionTpl:
      'Sensitive verification and passcode endpoints do not enforce per-account or per-IP throttling controls.',
    businessImpactTpl:
      'Automated high-frequency requests can degrade service availability or weaken short-code verification controls.',
    remediationTpl:
      'Implement distributed Redis-backed sliding-window rate limits, progressive lockouts, and monitoring alerts for repeated failures.',
    referencesJson: [
      'https://owasp.org/Top10/A04_2021-Insecure_Design/',
      'https://cwe.mitre.org/data/definitions/799.html',
    ],
  },
  {
    slug: 'missing-http-security-headers',
    title: 'Missing Defense-in-Depth HTTP Security Headers',
    titleAr: 'غياب ترويسات الأمان الأساسية في استجابات HTTP',
    owaspCategory: 'A05:2021',
    cweId: 'CWE-693',
    defaultCvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N',
    defaultSeverity: Severity.LOW,
    remediationHorizon: RemediationHorizon.LONG_TERM,
    descriptionTpl:
      'Web responses omit recommended protective headers including Content-Security-Policy (CSP), X-Content-Type-Options, and Referrer-Policy.',
    businessImpactTpl:
      'Reduces browser-side defense-in-depth protections against clickjacking, MIME confusion, and script execution issues.',
    remediationTpl:
      'Configure Helmet/reverse-proxy policies to emit strict Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options: DENY, and Strict-Transport-Security.',
    referencesJson: [
      'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/',
      'https://cwe.mitre.org/data/definitions/693.html',
    ],
  },
  {
    slug: 'outdated-third-party-components',
    title: 'Use of Outdated Third-Party Libraries with Known Advisories',
    titleAr: 'استخدام مكتبات ومكوّنات خارجية قديمة ذات تنبيهات أمنية معروفة',
    owaspCategory: 'A06:2021',
    cweId: 'CWE-1104',
    defaultCvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N',
    defaultSeverity: Severity.MEDIUM,
    remediationHorizon: RemediationHorizon.SHORT_TERM,
    descriptionTpl:
      'Application dependency manifests reference unsupported package versions that have published security advisories.',
    businessImpactTpl:
      'Increases exposure to publicly documented flaws and complicates compliance audits.',
    remediationTpl:
      'Upgrade dependencies to supported patched releases, lock versions in CI/CD, and enable automated Software Composition Analysis (SCA) checks.',
    referencesJson: [
      'https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/',
      'https://cwe.mitre.org/data/definitions/1104.html',
    ],
  },
  {
    slug: 'insufficient-session-mfa-hardening',
    title: 'Missing Multi-Factor Authentication on Privileged Administrative Roles',
    titleAr: 'عدم فرض المصادقة متعددة العوامل (MFA) على الحسابات الإدارية',
    owaspCategory: 'A07:2021',
    cweId: 'CWE-308',
    defaultCvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',
    defaultSeverity: Severity.HIGH,
    remediationHorizon: RemediationHorizon.IMMEDIATE_24_72H,
    descriptionTpl:
      'Administrative accounts can authenticate using single-factor credentials without requiring TOTP or WebAuthn verification.',
    businessImpactTpl:
      'Compromised credentials directly grant administrative capabilities across sensitive customer environments.',
    remediationTpl:
      'Mandate TOTP/FIDO2 MFA for all privileged accounts, enforce short-lived access tokens, and implement rotating HttpOnly refresh tokens with reuse detection.',
    referencesJson: [
      'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/',
      'https://cwe.mitre.org/data/definitions/308.html',
    ],
  },
  {
    slug: 'unsigned-artifact-integrity-verification',
    title: 'Missing Integrity Verification for Uploaded & External Artifacts',
    titleAr: 'غياب التحقق من سلامة الملفات والموارد الخارجية',
    owaspCategory: 'A08:2021',
    cweId: 'CWE-353',
    defaultCvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:H/A:N',
    defaultSeverity: Severity.MEDIUM,
    remediationHorizon: RemediationHorizon.SHORT_TERM,
    descriptionTpl:
      'Client-side scripts and imported configuration bundles are loaded without cryptographic digest verification (SRI / SHA-256 checksums).',
    businessImpactTpl:
      'Tampered upstream assets or corrupted pipeline artifacts could be processed without detection.',
    remediationTpl:
      'Enforce Subresource Integrity (SRI) attributes for external assets and verify cryptographic hashes on all imported files and CI artifacts.',
    referencesJson: [
      'https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/',
      'https://cwe.mitre.org/data/definitions/353.html',
    ],
  },
  {
    slug: 'insufficient-security-audit-logging',
    title: 'Insufficient Immutable Audit Logging for Sensitive Actions',
    titleAr: 'قصور في سجلات التدقيق غير القابلة للتعديل للعمليات الحساسة',
    owaspCategory: 'A09:2021',
    cweId: 'CWE-778',
    defaultCvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N',
    defaultSeverity: Severity.LOW,
    remediationHorizon: RemediationHorizon.LONG_TERM,
    descriptionTpl:
      'Role modifications, report exports, and failed login events are not consistently persisted in a tamper-evident audit trail.',
    businessImpactTpl:
      'Delays incident detection, weakens forensic investigation, and hampers regulatory auditability.',
    remediationTpl:
      'Record structured immutable audit events (actor, action, entity, timestamp, IP, user-agent) for all security-relevant state transitions and stream logs to SIEM.',
    referencesJson: [
      'https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/',
      'https://cwe.mitre.org/data/definitions/778.html',
    ],
  },
  {
    slug: 'unrestricted-server-side-resource-fetching',
    title: 'Insufficient Egress Controls on Server-Side Resource Rendering',
    titleAr: 'ضعف قيود الاتصال الصادر أثناء معالجة الموارد على الخادم',
    owaspCategory: 'A10:2021',
    cweId: 'CWE-918',
    defaultCvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N',
    defaultSeverity: Severity.HIGH,
    remediationHorizon: RemediationHorizon.IMMEDIATE_24_72H,
    descriptionTpl:
      'Server-side document conversion services process untrusted markup without isolating network egress or validating URI schemes.',
    businessImpactTpl:
      'Could allow server-side requests to unintended internal services or cloud metadata endpoints.',
    remediationTpl:
      'Run document renderers in air-gapped containers (network_mode: none), sanitize markup with DOMPurify, and inline pre-validated Base64 data URIs.',
    referencesJson: [
      'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/',
      'https://cwe.mitre.org/data/definitions/918.html',
    ],
  },
];

async function main() {
  console.log('Seeding OWASP Top 10:2021 templates, demo organization, RBAC users, and sample assessment...');

  // 1. Upsert OWASP Top 10 / CWE Vulnerability Templates
  const templateBySlug = new Map<string, string>();
  for (const tpl of OWASP_TEMPLATES) {
    const saved = await prisma.vulnerabilityTemplate.upsert({
      where: { slug: tpl.slug },
      update: { ...tpl },
      create: { ...tpl },
    });
    templateBySlug.set(tpl.slug, saved.id);
  }

  // 2. Demo Client Organization
  const demoOrg = await prisma.organization.upsert({
    where: { id: 'org_demo_fintrust' },
    update: { name: 'FinTrust Digital Banking' },
    create: {
      id: 'org_demo_fintrust',
      name: 'FinTrust Digital Banking',
      industry: 'Financial Services / FinTech',
      contactEmail: 'security-office@fintrust.example',
      contactPhone: '+20-2-5550-1920',
    },
  });

  // 3. Demo Users (Admin, Lead Pentester, Pentester, Client Viewer)
  const demoPasswordHash = hashPassword('DemoPass#2026!');

  const adminUser = await prisma.user.upsert({
    where: { email: 'admin@vulnops.demo' },
    update: { fullName: 'Tariq Al-Mansoor (AppSec Admin)', role: GlobalRole.ADMIN },
    create: {
      id: 'usr_demo_admin',
      email: 'admin@vulnops.demo',
      fullName: 'Tariq Al-Mansoor (AppSec Admin)',
      passwordHash: demoPasswordHash,
      role: GlobalRole.ADMIN,
      isActive: true,
    },
  });

  const leadUser = await prisma.user.upsert({
    where: { email: 'lead@vulnops.demo' },
    update: { fullName: 'Nadia Hassan (Lead Pentester)', role: GlobalRole.LEAD },
    create: {
      id: 'usr_demo_lead',
      email: 'lead@vulnops.demo',
      fullName: 'Nadia Hassan (Lead Pentester)',
      passwordHash: demoPasswordHash,
      role: GlobalRole.LEAD,
      isActive: true,
    },
  });

  const pentesterUser = await prisma.user.upsert({
    where: { email: 'pentester@vulnops.demo' },
    update: { fullName: 'Omar Khaled (Security Engineer)', role: GlobalRole.PENTESTER },
    create: {
      id: 'usr_demo_pentester',
      email: 'pentester@vulnops.demo',
      fullName: 'Omar Khaled (Security Engineer)',
      passwordHash: demoPasswordHash,
      role: GlobalRole.PENTESTER,
      isActive: true,
    },
  });

  const clientUser = await prisma.user.upsert({
    where: { email: 'client@fintrust.demo' },
    update: {
      fullName: 'Salma Youssef (FinTrust CISO Office)',
      role: GlobalRole.CLIENT,
      organizationId: demoOrg.id,
    },
    create: {
      id: 'usr_demo_client',
      email: 'client@fintrust.demo',
      fullName: 'Salma Youssef (FinTrust CISO Office)',
      passwordHash: demoPasswordHash,
      role: GlobalRole.CLIENT,
      organizationId: demoOrg.id,
      isActive: true,
    },
  });

  // 4. Demo Assessment
  const assessment = await prisma.assessment.upsert({
    where: { id: 'asmt_demo_fintrust_q4' },
    update: { status: AssessmentStatus.REVIEW },
    create: {
      id: 'asmt_demo_fintrust_q4',
      organizationId: demoOrg.id,
      title: 'FinTrust Customer Portal & Open Banking API Security Assessment',
      scopeSummary:
        'External black-box and grey-box application security review covering portal.fintrust.example, api.fintrust.example, and edge TLS gateway (203.0.113.42) aligned with OWASP Top 10:2021.',
      methodology: AssessmentMethodology.OWASP_TOP_10_2021,
      classification: ClassificationLevel.TLP_AMBER,
      startDate: new Date('2026-11-10T09:00:00Z'),
      endDate: new Date('2026-11-28T17:00:00Z'),
      status: AssessmentStatus.REVIEW,
      executiveSummary:
        'The assessment identified 5 security findings across the Customer Portal and Open Banking API: 1 Critical, 1 High, 1 Medium, 1 Low, and 1 Informational observation. Immediate remediation is recommended within 24–72 hours for object-level access control and parameterized data query enforcement.',
    },
  });

  // 5. Assessment Members (Project-Level RBAC)
  const memberships: Array<{ userId: string; projectRole: ProjectRole }> = [
    { userId: leadUser.id, projectRole: ProjectRole.LEAD_PENTESTER },
    { userId: pentesterUser.id, projectRole: ProjectRole.PENTESTER },
    { userId: adminUser.id, projectRole: ProjectRole.REVIEWER },
    { userId: clientUser.id, projectRole: ProjectRole.CLIENT_VIEWER },
  ];

  for (const m of memberships) {
    await prisma.assessmentMember.upsert({
      where: {
        assessmentId_userId: { assessmentId: assessment.id, userId: m.userId },
      },
      update: { projectRole: m.projectRole },
      create: {
        assessmentId: assessment.id,
        userId: m.userId,
        projectRole: m.projectRole,
      },
    });
  }

  // 6. Demo Assets
  const apiAsset = await prisma.asset.upsert({
    where: { id: 'asset_demo_api' },
    update: {},
    create: {
      id: 'asset_demo_api',
      assessmentId: assessment.id,
      identifier: 'https://api.fintrust.example',
      assetType: AssetType.API,
      port: 443,
      service: 'https',
      criticality: AssetCriticality.CRITICAL,
    },
  });

  const portalAsset = await prisma.asset.upsert({
    where: { id: 'asset_demo_portal' },
    update: {},
    create: {
      id: 'asset_demo_portal',
      assessmentId: assessment.id,
      identifier: 'https://portal.fintrust.example',
      assetType: AssetType.WEB_APP,
      port: 443,
      service: 'https',
      criticality: AssetCriticality.HIGH,
    },
  });

  const edgeAsset = await prisma.asset.upsert({
    where: { id: 'asset_demo_edge' },
    update: {},
    create: {
      id: 'asset_demo_edge',
      assessmentId: assessment.id,
      identifier: '203.0.113.42',
      assetType: AssetType.IP_HOST,
      port: 443,
      service: 'nginx-edge',
      criticality: AssetCriticality.HIGH,
    },
  });

  // 7. Demo Findings (VULN-001 .. VULN-005)
  const demoFindings = [
    {
      id: 'fnd_demo_001',
      findingCode: 'VULN-001',
      templateSlug: 'improper-input-neutralization-query',
      title: 'Unparameterized Filter Parameter in Transaction Search Endpoint',
      owaspCategory: 'A03:2021',
      cweId: 'CWE-89',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      cvssBaseScore: '9.8',
      finalScore: '9.8',
      severity: Severity.CRITICAL,
      status: FindingStatus.CONFIRMED,
      remediationHorizon: RemediationHorizon.IMMEDIATE_24_72H,
      description:
        'The /api/v1/transactions/search endpoint dynamically builds its ORDER BY and filter predicate from the query parameter without allowlist validation or ORM parameterization.',
      businessImpact:
        'High risk of unauthorized cross-customer ledger inspection and data integrity degradation.',
      remediation:
        'Refactor the repository layer to use Prisma typed filters and an explicit enum allowlist for sortable column names.',
      assetId: apiAsset.id,
      endpoint: '/api/v1/transactions/search',
      parameter: 'sortBy',
    },
    {
      id: 'fnd_demo_002',
      findingCode: 'VULN-002',
      templateSlug: 'broken-object-level-authorization',
      title: 'Missing Ownership Verification on Statement Download Endpoint',
      owaspCategory: 'A01:2021',
      cweId: 'CWE-639',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
      cvssBaseScore: '8.1',
      finalScore: '8.1',
      severity: Severity.HIGH,
      status: FindingStatus.RETEST_REQUESTED,
      remediationHorizon: RemediationHorizon.IMMEDIATE_24_72H,
      description:
        'Authenticated users requesting /api/v1/statements/{statementId} are not verified against the statement owner organization and account ID.',
      businessImpact:
        'Exposure of confidential customer financial statements across tenant boundaries.',
      remediation:
        'Scope statement queries by authenticated userId and organizationId in the database WHERE clause and add automated authorization regression tests.',
      assetId: apiAsset.id,
      endpoint: '/api/v1/statements/{statementId}',
      parameter: 'statementId',
    },
    {
      id: 'fnd_demo_003',
      findingCode: 'VULN-003',
      templateSlug: 'weak-tls-cryptographic-configuration',
      title: 'Legacy TLS 1.1 Protocol Enabled on Edge Load Balancer',
      owaspCategory: 'A02:2021',
      cweId: 'CWE-327',
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
      cvssBaseScore: '5.9',
      finalScore: '5.9',
      severity: Severity.MEDIUM,
      status: FindingStatus.IN_REMEDIATION,
      remediationHorizon: RemediationHorizon.SHORT_TERM,
      description:
        'Port 443 on 203.0.113.42 still accepts TLS 1.1 handshakes in addition to TLS 1.2 and TLS 1.3.',
      businessImpact:
        'Non-compliance with financial transport encryption standards and PCI-DSS 4.0 requirements.',
      remediation:
        'Update nginx ssl_protocols directive to TLSv1.2 TLSv1.3 only and verify via automated TLS configuration checks.',
      assetId: edgeAsset.id,
      endpoint: '203.0.113.42:443',
      parameter: null,
    },
    {
      id: 'fnd_demo_004',
      findingCode: 'VULN-004',
      templateSlug: 'missing-http-security-headers',
      title: 'Missing Content-Security-Policy Header on Customer Portal',
      owaspCategory: 'A05:2021',
      cweId: 'CWE-693',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N',
      cvssBaseScore: '3.5',
      finalScore: '3.5',
      severity: Severity.LOW,
      status: FindingStatus.RESOLVED,
      remediationHorizon: RemediationHorizon.LONG_TERM,
      description:
        'Responses returned by portal.fintrust.example omit Content-Security-Policy and Permissions-Policy headers.',
      businessImpact:
        'Reduced browser-level defense-in-depth hardening for customer sessions.',
      remediation:
        'Deploy a strict nonce-based Content-Security-Policy header via the reverse proxy or Next.js middleware.',
      assetId: portalAsset.id,
      endpoint: '/dashboard',
      parameter: null,
    },
    {
      id: 'fnd_demo_005',
      findingCode: 'VULN-005',
      templateSlug: 'insufficient-security-audit-logging',
      title: 'Verbose Server Version Banner Exposed in HTTP Response Header',
      owaspCategory: 'A05:2021',
      cweId: 'CWE-200',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N',
      cvssBaseScore: '0.0',
      finalScore: '0.0',
      severity: Severity.INFO,
      status: FindingStatus.ACCEPTED_RISK,
      remediationHorizon: RemediationHorizon.LONG_TERM,
      description:
        'The edge proxy emits exact patch version metadata in the Server response header.',
      businessImpact:
        'Minimal direct risk; assists passive reconnaissance during asset inventory.',
      remediation:
        'Enable server_tokens off in nginx configuration to suppress version numbers.',
      assetId: edgeAsset.id,
      endpoint: '/',
      parameter: null,
    },
  ];

  for (const f of demoFindings) {
    const fingerprint = sha256(`${assessment.id}|${f.findingCode}|${f.endpoint}`);
    const savedFinding = await prisma.finding.upsert({
      where: {
        assessmentId_findingCode: {
          assessmentId: assessment.id,
          findingCode: f.findingCode,
        },
      },
      update: { status: f.status },
      create: {
        id: f.id,
        assessmentId: assessment.id,
        findingCode: f.findingCode,
        templateId: templateBySlug.get(f.templateSlug),
        createdById: leadUser.id,
        title: f.title,
        owaspCategory: f.owaspCategory,
        owaspVersion: '2021',
        cweId: f.cweId,
        cvssVersion: CvssVersion.V3_1,
        cvssVector: f.cvssVector,
        cvssBaseScore: f.cvssBaseScore,
        finalScore: f.finalScore,
        severity: f.severity,
        status: f.status,
        remediationHorizon: f.remediationHorizon,
        description: f.description,
        businessImpact: f.businessImpact,
        remediation: f.remediation,
        referencesJson: ['https://owasp.org/www-project-top-ten/'],
        fingerprintHash: fingerprint,
      },
    });

    await prisma.findingAsset.upsert({
      where: {
        findingId_assetId_affectedEndpoint: {
          findingId: savedFinding.id,
          assetId: f.assetId,
          affectedEndpoint: f.endpoint,
        },
      },
      update: {},
      create: {
        findingId: savedFinding.id,
        assetId: f.assetId,
        affectedEndpoint: f.endpoint,
        parameterName: f.parameter,
      },
    });
  }

  // 8. Demo Redacted Evidence + Retest Record for VULN-002
  const existingEvidences = await prisma.findingEvidence.count({
    where: { findingId: 'fnd_demo_002' },
  });
  if (existingEvidences === 0) {
    await prisma.findingEvidence.createMany({
      data: [
        {
          findingId: 'fnd_demo_002',
          type: EvidenceType.STEPS,
          caption: 'Verification Steps (Authorized Test Accounts)',
          contentText:
            '1. Authenticate as Test Account A and record statement ID STMT-10042.\n2. Authenticate as Test Account B (separate organization).\n3. Request GET /api/v1/statements/STMT-10042 with Account B session.\n4. Observe HTTP 200 response returning Account A statement metadata.',
          isRedacted: false,
          sortOrder: 1,
        },
        {
          findingId: 'fnd_demo_002',
          type: EvidenceType.HTTP_REQUEST,
          caption: 'Redacted HTTP Request Sample',
          contentText:
            'GET /api/v1/statements/STMT-10042 HTTP/1.1\nHost: api.fintrust.example\nAuthorization: Bearer [REDACTED]\nX-Request-Id: demo-audit-002',
          isRedacted: true,
          sortOrder: 2,
        },
      ],
    });
  }

  const existingRetests = await prisma.findingRetest.count({
    where: { findingId: 'fnd_demo_002' },
  });
  if (existingRetests === 0) {
    await prisma.findingRetest.create({
      data: {
        findingId: 'fnd_demo_002',
        requestedById: clientUser.id,
        status: RetestStatus.REQUESTED,
        requestNotes: 'Deployed ownership guard in release v2.14.3; ready for verification.',
      },
    });
  }

  // 9. Frozen Demo Report Snapshot (Demo Passcode: 246810)
  const demoShareToken = 'demo-fintrust-q4-2026-report-token';
  await prisma.reportSnapshot.upsert({
    where: { id: 'snap_demo_v1' },
    update: {},
    create: {
      id: 'snap_demo_v1',
      assessmentId: assessment.id,
      versionLabel: 'v1.0-Demo',
      reportType: ReportType.FULL,
      classification: ClassificationLevel.TLP_AMBER,
      shareTokenHash: sha256(demoShareToken),
      passcodeHash: hashPassword('246810'),
      expiresAt: new Date('2027-06-01T00:00:00Z'),
      createdById: leadUser.id,
      frozenPayloadJson: {
        assessmentTitle: assessment.title,
        organizationName: demoOrg.name,
        classification: 'TLP_AMBER',
        generatedAt: '2026-12-01T09:00:00Z',
        summaryCounts: { CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 1, INFO: 1 },
        team: [
          { name: leadUser.fullName, role: 'LEAD_PENTESTER' },
          { name: pentesterUser.fullName, role: 'PENTESTER' },
          { name: adminUser.fullName, role: 'REVIEWER' },
        ],
      },
    },
  });

  // 10. Idempotent Initial Audit Log Entry
  const existingSeedAudit = await prisma.auditLog.findFirst({
    where: { action: 'SYSTEM_SEED_COMPLETED', entityId: assessment.id },
  });
  if (!existingSeedAudit) {
    await prisma.auditLog.create({
      data: {
        actorId: adminUser.id,
        action: 'SYSTEM_SEED_COMPLETED',
        entityType: 'Assessment',
        entityId: assessment.id,
        metadataJson: {
          templatesSeeded: OWASP_TEMPLATES.length,
          findingsSeeded: demoFindings.length,
          demoModeReady: true,
        },
      },
    });
  }

  console.log('Seed completed successfully.');
}

main()
  .catch((err) => {
    console.error('Seed failed:', err);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
