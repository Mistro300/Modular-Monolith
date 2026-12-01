import { defaultCvssEngine } from '@vulnops/cvss-engine';
import {
  AuthUserProfile,
  FindingStatus,
  GlobalRole,
  OWASP_TOP_10_2021,
  RemediationHorizon,
  Severity,
  StagingTriageStatus,
} from '@vulnops/shared-types';

const DEMO_USERS: Record<string, AuthUserProfile> = {
  'admin@vulnops.demo': {
    id: 'usr_demo_admin',
    email: 'admin@vulnops.demo',
    fullName: 'Tariq Al-Mansoor (AppSec Admin)',
    role: GlobalRole.ADMIN,
    organizationId: null,
    mfaEnabled: false,
  },
  'lead@vulnops.demo': {
    id: 'usr_demo_lead',
    email: 'lead@vulnops.demo',
    fullName: 'Nadia Hassan (Lead Pentester)',
    role: GlobalRole.LEAD,
    organizationId: null,
    mfaEnabled: false,
  },
  'client@fintrust.demo': {
    id: 'usr_demo_client',
    email: 'client@fintrust.demo',
    fullName: 'Salma Youssef (FinTrust CISO Office)',
    role: GlobalRole.CLIENT,
    organizationId: 'org_demo_fintrust',
    mfaEnabled: false,
  },
};

const DEMO_TEMPLATES = OWASP_TOP_10_2021.map((cat, idx) => ({
  id: `tpl_demo_${idx + 1}`,
  slug: cat.code.toLowerCase().replace(':', '-'),
  title: `${cat.nameEn} Remediation Pattern`,
  titleAr: cat.nameAr,
  owaspCategory: cat.code,
  owaspVersion: '2021',
  cweId: ['CWE-639', 'CWE-327', 'CWE-89', 'CWE-799', 'CWE-693', 'CWE-1104', 'CWE-308', 'CWE-353', 'CWE-778', 'CWE-918'][idx],
  defaultCvssVector:
    idx === 2
      ? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
      : idx === 0 || idx === 6 || idx === 9
        ? 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N'
        : 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
  defaultSeverity:
    idx === 2 ? Severity.CRITICAL : idx === 0 || idx === 6 || idx === 9 ? Severity.HIGH : Severity.MEDIUM,
  remediationHorizon:
    idx === 2 || idx === 0 ? RemediationHorizon.IMMEDIATE_24_72H : RemediationHorizon.SHORT_TERM,
  descriptionTpl: `Standardized OWASP Top 10:2021 assessment finding template for ${cat.code} (${cat.nameEn}).`,
  businessImpactTpl: 'Potential unauthorized access, data exposure, or compliance impact across scoped assets.',
  remediationTpl: `Apply OWASP ASVS controls and automated regression verification for ${cat.nameEn}.`,
  referencesJson: ['https://owasp.org/www-project-top-ten/'],
}));

const demoState = {
  currentUser: null as AuthUserProfile | null,
  assets: [
    { id: 'asset_demo_api', identifier: 'https://api.fintrust.example', assetType: 'API', port: 443, service: 'https', criticality: 'CRITICAL' },
    { id: 'asset_demo_portal', identifier: 'https://portal.fintrust.example', assetType: 'WEB_APP', port: 443, service: 'https', criticality: 'HIGH' },
    { id: 'asset_demo_edge', identifier: '203.0.113.42', assetType: 'IP_HOST', port: 443, service: 'nginx-edge', criticality: 'HIGH' },
  ],
  findings: [
    {
      id: 'fnd_demo_001',
      findingCode: 'VULN-001',
      title: 'Unparameterized Filter Parameter in Transaction Search Endpoint',
      owaspCategory: 'A03:2021',
      cweId: 'CWE-89',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      finalScore: 9.8,
      severity: Severity.CRITICAL,
      status: FindingStatus.CONFIRMED,
      remediationHorizon: RemediationHorizon.IMMEDIATE_24_72H,
      description: 'The /api/v1/transactions/search endpoint dynamically builds its ORDER BY filter predicate without allowlist validation or ORM parameterization.',
      businessImpact: 'High risk of unauthorized cross-customer ledger inspection and data integrity degradation.',
      remediation: 'Refactor repository queries to use Prisma typed filters and an explicit enum allowlist.',
      referencesJson: ['https://owasp.org/Top10/A03_2021-Injection/'],
      assets: [{ assetId: 'asset_demo_api', affectedEndpoint: '/api/v1/transactions/search', parameterName: 'sortBy', asset: { id: 'asset_demo_api', identifier: 'https://api.fintrust.example', assetType: 'API' } }],
      evidences: [],
      retests: [],
    },
    {
      id: 'fnd_demo_002',
      findingCode: 'VULN-002',
      title: 'Missing Ownership Verification on Statement Download Endpoint',
      owaspCategory: 'A01:2021',
      cweId: 'CWE-639',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',
      finalScore: 8.1,
      severity: Severity.HIGH,
      status: FindingStatus.RETEST_REQUESTED,
      remediationHorizon: RemediationHorizon.IMMEDIATE_24_72H,
      description: 'Authenticated users requesting /api/v1/statements/{statementId} are not verified against the statement owner organization.',
      businessImpact: 'Exposure of confidential customer financial statements across tenant boundaries.',
      remediation: 'Scope database queries strictly by authenticated userId and organizationId.',
      referencesJson: ['https://owasp.org/Top10/A01_2021-Broken_Access_Control/'],
      assets: [{ assetId: 'asset_demo_api', affectedEndpoint: '/api/v1/statements/{statementId}', parameterName: 'statementId', asset: { id: 'asset_demo_api', identifier: 'https://api.fintrust.example', assetType: 'API' } }],
      evidences: [
        {
          id: 'ev_demo_1',
          type: 'STEPS',
          caption: 'Verification Steps (Authorized Test Accounts)',
          contentText: '1. Authenticate as Test Account A and record statement ID STMT-10042.\n2. Authenticate as Test Account B.\n3. Request GET /api/v1/statements/STMT-10042.',
          isRedacted: false,
          exifStripped: false,
        },
        {
          id: 'ev_demo_2',
          type: 'HTTP_REQUEST',
          caption: 'Redacted HTTP Request Sample',
          contentText: 'GET /api/v1/statements/STMT-10042 HTTP/1.1\nHost: api.fintrust.example\nAuthorization: Bearer [REDACTED]',
          isRedacted: true,
          exifStripped: false,
        },
      ],
      retests: [
        {
          id: 'rt_demo_1',
          status: 'REQUESTED',
          requestNotes: 'Deployed ownership guard in release v2.14.3; ready for verification.',
          requestedAt: '2026-12-01T09:00:00Z',
          requestedBy: { id: 'usr_demo_client', fullName: 'Salma Youssef (FinTrust CISO Office)' },
          verifiedBy: null,
        },
      ],
    },
    {
      id: 'fnd_demo_003',
      findingCode: 'VULN-003',
      title: 'Legacy TLS 1.1 Protocol Enabled on Edge Load Balancer',
      owaspCategory: 'A02:2021',
      cweId: 'CWE-327',
      cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
      finalScore: 5.9,
      severity: Severity.MEDIUM,
      status: FindingStatus.IN_REMEDIATION,
      remediationHorizon: RemediationHorizon.SHORT_TERM,
      description: 'Port 443 on 203.0.113.42 still accepts TLS 1.1 handshakes in addition to TLS 1.2 and TLS 1.3.',
      businessImpact: 'Non-compliance with PCI-DSS 4.0 cryptographic baselines.',
      remediation: 'Update nginx ssl_protocols directive to TLSv1.2 TLSv1.3 only.',
      referencesJson: ['https://owasp.org/Top10/A02_2021-Cryptographic_Failures/'],
      assets: [{ assetId: 'asset_demo_edge', affectedEndpoint: '203.0.113.42:443', parameterName: null, asset: { id: 'asset_demo_edge', identifier: '203.0.113.42', assetType: 'IP_HOST' } }],
      evidences: [],
      retests: [],
    },
    {
      id: 'fnd_demo_004',
      findingCode: 'VULN-004',
      title: 'Missing Content-Security-Policy Header on Customer Portal',
      owaspCategory: 'A05:2021',
      cweId: 'CWE-693',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N',
      finalScore: 3.5,
      severity: Severity.LOW,
      status: FindingStatus.RESOLVED,
      remediationHorizon: RemediationHorizon.LONG_TERM,
      description: 'Responses returned by portal.fintrust.example omit Content-Security-Policy headers.',
      businessImpact: 'Reduced browser defense-in-depth hardening.',
      remediation: 'Deploy a strict nonce-based Content-Security-Policy header.',
      referencesJson: ['https://owasp.org/Top10/A05_2021-Security_Misconfiguration/'],
      assets: [{ assetId: 'asset_demo_portal', affectedEndpoint: '/dashboard', parameterName: null, asset: { id: 'asset_demo_portal', identifier: 'https://portal.fintrust.example', assetType: 'WEB_APP' } }],
      evidences: [],
      retests: [],
    },
    {
      id: 'fnd_demo_005',
      findingCode: 'VULN-005',
      title: 'Verbose Server Version Banner Exposed in HTTP Response Header',
      owaspCategory: 'A05:2021',
      cweId: 'CWE-200',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N',
      finalScore: 0.0,
      severity: Severity.INFO,
      status: FindingStatus.ACCEPTED_RISK,
      remediationHorizon: RemediationHorizon.LONG_TERM,
      description: 'The edge proxy emits exact patch version metadata in the Server response header.',
      businessImpact: 'Minimal direct risk; assists passive reconnaissance.',
      remediation: 'Enable server_tokens off in nginx configuration.',
      referencesJson: [],
      assets: [{ assetId: 'asset_demo_edge', affectedEndpoint: '/', parameterName: null, asset: { id: 'asset_demo_edge', identifier: '203.0.113.42', assetType: 'IP_HOST' } }],
      evidences: [],
      retests: [],
    },
  ] as any[],
  snapshots: [
    {
      id: 'snap_demo_v1',
      versionLabel: 'v1.0-Demo',
      reportType: 'FULL',
      classification: 'TLP_AMBER',
      shareToken: 'demo-fintrust-q4-2026-report-token' as string | null,
      passcode: '246810' as string | null,
      expiresAt: '2027-06-01T00:00:00Z',
      revokedAt: null as string | null,
      createdAt: '2026-12-01T09:00:00Z',
    },
  ],
  imports: [] as any[],
};

function computeSummary() {
  const severityCounts: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  let closed = 0;
  let sum = 0;
  let max = 0;
  for (const f of demoState.findings) {
    severityCounts[f.severity as Severity]++;
    if (f.status === FindingStatus.RESOLVED || f.status === FindingStatus.ACCEPTED_RISK) closed++;
    sum += Number(f.finalScore);
    if (Number(f.finalScore) > max) max = Number(f.finalScore);
  }
  const total = demoState.findings.length;
  return {
    total,
    severityCounts,
    avgCvssScore: total ? Number((sum / total).toFixed(1)) : 0,
    maxCvssScore: max,
    remediationProgress: total ? Math.round((closed / total) * 100) : 100,
  };
}

function buildReportPayload(versionLabel = 'Live Draft') {
  const s = computeSummary();
  return {
    assessmentTitle: 'FinTrust Customer Portal & Open Banking API Security Assessment',
    organizationName: 'FinTrust Digital Banking',
    organizationIndustry: 'Financial Services / FinTech',
    classification: 'TLP_AMBER',
    methodology: 'OWASP_TOP_10_2021',
    scopeSummary: 'External application security review covering portal.fintrust.example, api.fintrust.example, and edge TLS gateway (203.0.113.42).',
    executiveSummary: 'The assessment identified 5 security findings across the Customer Portal and Open Banking API. Immediate remediation is recommended within 24–72 hours for object-level access control and parameterized query enforcement.',
    startDate: '2026-11-10T09:00:00Z',
    endDate: '2026-11-28T17:00:00Z',
    versionLabel,
    generatedAt: new Date().toISOString(),
    team: [
      { name: 'Nadia Hassan (Lead Pentester)', role: 'LEAD_PENTESTER' },
      { name: 'Omar Khaled (Security Engineer)', role: 'PENTESTER' },
    ],
    summaryCounts: s.severityCounts,
    avgCvssScore: s.avgCvssScore,
    maxCvssScore: s.maxCvssScore,
    remediationProgress: s.remediationProgress,
    findings: demoState.findings.map((f) => ({
      ...f,
      finalScore: Number(f.finalScore),
      affectedAssets: (f.assets ?? []).map((a: any) => ({
        identifier: a.asset?.identifier ?? a.assetId,
        endpoint: a.affectedEndpoint,
      })),
    })),
  };
}

export async function handleDemoRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase();
  const [cleanPath, queryStr] = path.split('?');
  const params = new URLSearchParams(queryStr ?? '');
  const body =
    typeof options.body === 'string' && options.body ? JSON.parse(options.body) : undefined;

  // Auth
  if (cleanPath === '/auth/login' && method === 'POST') {
    const email = String(body?.email ?? '').toLowerCase();
    const user = DEMO_USERS[email] ?? DEMO_USERS['lead@vulnops.demo'];
    demoState.currentUser = user;
    return { mfaRequired: false, accessToken: 'demo_in_memory_token', user } as T;
  }
  if (cleanPath === '/auth/refresh' && method === 'POST') {
    if (!demoState.currentUser) throw new Error('Not signed in');
    return { accessToken: 'demo_in_memory_token', user: demoState.currentUser } as T;
  }
  if (cleanPath === '/auth/logout' && method === 'POST') {
    demoState.currentUser = null;
    return { ok: true } as T;
  }

  // Templates
  if (cleanPath === '/templates' && method === 'GET') {
    const cat = params.get('owaspCategory');
    const q = (params.get('search') ?? '').toLowerCase();
    return DEMO_TEMPLATES.filter(
      (t) =>
        (!cat || t.owaspCategory === cat) &&
        (!q || t.title.toLowerCase().includes(q) || t.cweId.toLowerCase().includes(q)),
    ) as T;
  }

  // Assessments
  if (cleanPath === '/assessments' && method === 'GET') {
    const s = computeSummary();
    return [
      {
        id: 'asmt_demo_fintrust_q4',
        title: 'FinTrust Customer Portal & Open Banking API Security Assessment',
        scopeSummary: 'External review covering portal.fintrust.example, api.fintrust.example, and 203.0.113.42.',
        methodology: 'OWASP_TOP_10_2021',
        classification: 'TLP_AMBER',
        status: 'REVIEW',
        startDate: '2026-11-10T09:00:00Z',
        endDate: '2026-11-28T17:00:00Z',
        organization: { id: 'org_demo_fintrust', name: 'FinTrust Digital Banking' },
        severityCounts: s.severityCounts,
        maxCvssScore: s.maxCvssScore,
        remediationRate: s.remediationProgress,
        _count: { assets: demoState.assets.length, findings: s.total, reportSnapshots: demoState.snapshots.length },
      },
    ] as T;
  }

  if (cleanPath === '/assessments/organizations') {
    return [{ id: 'org_demo_fintrust', name: 'FinTrust Digital Banking' }] as T;
  }

  if (cleanPath.endsWith('/assets') && method === 'GET') {
    return demoState.assets as T;
  }

  // Dashboard
  if (cleanPath.endsWith('/dashboard') && method === 'GET') {
    const s = computeSummary();
    const severityVsStatus: Record<Severity, { open: number; closed: number }> = {
      CRITICAL: { open: 0, closed: 0 },
      HIGH: { open: 0, closed: 0 },
      MEDIUM: { open: 0, closed: 0 },
      LOW: { open: 0, closed: 0 },
      INFO: { open: 0, closed: 0 },
    };
    const owaspCounts = new Map<string, number>();
    for (const f of demoState.findings) {
      const closed = f.status === FindingStatus.RESOLVED || f.status === FindingStatus.ACCEPTED_RISK;
      severityVsStatus[f.severity as Severity][closed ? 'closed' : 'open']++;
      owaspCounts.set(f.owaspCategory, (owaspCounts.get(f.owaspCategory) ?? 0) + 1);
    }
    const openWeighted =
      severityVsStatus.CRITICAL.open * 30 +
      severityVsStatus.HIGH.open * 18 +
      severityVsStatus.MEDIUM.open * 8 +
      severityVsStatus.LOW.open * 3;
    const riskScore = Math.min(100, openWeighted);
    return {
      assessment: {
        id: 'asmt_demo_fintrust_q4',
        title: 'FinTrust Customer Portal & Open Banking API Security Assessment',
        classification: 'TLP_AMBER',
        status: 'REVIEW',
        organization: { id: 'org_demo_fintrust', name: 'FinTrust Digital Banking' },
      },
      assets: demoState.assets,
      kpis: {
        totalFindings: s.total,
        severityCounts: s.severityCounts,
        avgCvssScore: s.avgCvssScore,
        maxCvssScore: s.maxCvssScore,
        remediationProgress: s.remediationProgress,
        overallRiskScore: riskScore,
        overallRiskLabel: riskScore >= 70 ? 'CRITICAL' : riskScore >= 40 ? 'HIGH' : 'MODERATE',
      },
      owaspCoverage: OWASP_TOP_10_2021.map((c) => ({ ...c, count: owaspCounts.get(c.code) ?? 0 })),
      severityVsStatus,
      topVulnerableAssets: [
        { assetId: 'asset_demo_api', identifier: 'https://api.fintrust.example', assetType: 'API', total: 2, critical: 1, high: 1, maxCvss: 9.8 },
        { assetId: 'asset_demo_edge', identifier: '203.0.113.42', assetType: 'IP_HOST', total: 2, critical: 0, high: 0, maxCvss: 5.9 },
        { assetId: 'asset_demo_portal', identifier: 'https://portal.fintrust.example', assetType: 'WEB_APP', total: 1, critical: 0, high: 0, maxCvss: 3.5 },
      ],
      priorityFindings: demoState.findings.filter(
        (f) => f.severity === Severity.CRITICAL || f.severity === Severity.HIGH,
      ),
    } as T;
  }

  // Findings list / create / detail / update
  if (/\/assessments\/[^/]+\/findings$/.test(cleanPath) && method === 'GET') {
    const sev = params.get('severity');
    const st = params.get('status');
    const cat = params.get('owaspCategory');
    const q = (params.get('search') ?? '').toLowerCase();
    return demoState.findings
      .filter(
        (f) =>
          (!sev || f.severity === sev) &&
          (!st || f.status === st) &&
          (!cat || f.owaspCategory === cat) &&
          (!q || f.title.toLowerCase().includes(q) || f.findingCode.toLowerCase().includes(q)),
      )
      .map((f) => ({ ...f, _count: { evidences: f.evidences.length, retests: f.retests.length } })) as T;
  }

  if (/\/assessments\/[^/]+\/findings$/.test(cleanPath) && method === 'POST') {
    const cvss = defaultCvssEngine.calculate(body.cvssVector);
    const created = {
      id: `fnd_demo_${Date.now()}`,
      findingCode: `VULN-${String(demoState.findings.length + 1).padStart(3, '0')}`,
      ...body,
      cvssVector: cvss.vectorString,
      finalScore: cvss.finalScore,
      severity: cvss.severity,
      status: body.status ?? FindingStatus.DRAFT,
      assets: [],
      evidences: body.evidences ?? [],
      retests: [],
    };
    demoState.findings.unshift(created);
    return created as T;
  }

  const findingMatch = /\/assessments\/[^/]+\/findings\/([^/]+)$/.exec(cleanPath);
  if (findingMatch) {
    const found = demoState.findings.find((f) => f.id === findingMatch[1]) ?? demoState.findings[0];
    if (method === 'GET') return found as T;
    if (method === 'PATCH') {
      const cvss = body.cvssVector ? defaultCvssEngine.calculate(body.cvssVector) : null;
      Object.assign(found, body, cvss ? { finalScore: cvss.finalScore, severity: cvss.severity } : {});
      return found as T;
    }
  }

  // Retests
  const retestCreate = /\/findings\/([^/]+)\/retests$/.exec(cleanPath);
  if (retestCreate && method === 'POST') {
    const found = demoState.findings.find((f) => f.id === retestCreate[1]) ?? demoState.findings[0];
    const rt = {
      id: `rt_${Date.now()}`,
      status: 'REQUESTED',
      requestNotes: body.requestNotes,
      requestedAt: new Date().toISOString(),
      requestedBy: { id: demoState.currentUser?.id ?? 'u', fullName: demoState.currentUser?.fullName ?? 'Demo User' },
      verifiedBy: null,
    };
    found.retests.unshift(rt);
    found.status = FindingStatus.RETEST_REQUESTED;
    return rt as T;
  }

  const retestVerify = /\/findings\/([^/]+)\/retests\/([^/]+)\/verify$/.exec(cleanPath);
  if (retestVerify && method === 'PATCH') {
    const found = demoState.findings.find((f) => f.id === retestVerify[1]) ?? demoState.findings[0];
    const rt = found.retests.find((r: any) => r.id === retestVerify[2]);
    if (rt) {
      rt.status = body.outcome;
      rt.verificationNotes = body.verificationNotes;
      rt.verifiedAt = new Date().toISOString();
      rt.verifiedBy = { id: demoState.currentUser?.id ?? 'u', fullName: demoState.currentUser?.fullName ?? 'Lead Pentester' };
    }
    const newFindingStatus = body.outcome === 'PASSED_FIXED' ? FindingStatus.RESOLVED : FindingStatus.IN_REMEDIATION;
    found.status = newFindingStatus;
    return { ...rt, newFindingStatus } as T;
  }

  // Scan Imports
  if (cleanPath.endsWith('/imports') && method === 'GET') {
    return demoState.imports as T;
  }
  if (cleanPath.endsWith('/imports/upload') && method === 'POST') {
    const formData = options.body as FormData;
    const tool = String(formData?.get('sourceTool') ?? 'BURP');
    const file = formData?.get('file') as File | null;
    const text = file ? await file.text() : '';
    if (/<!\s*DOCTYPE\b|<!\s*ENTITY\b/i.test(text)) {
      throw new Error('XML security policy violation: DOCTYPE and ENTITY declarations are strictly forbidden (XXE protection)');
    }
    const staged = {
      id: `imp_${Date.now()}`,
      sourceTool: tool,
      originalFilename: file?.name ?? 'demo_scan.xml',
      status: 'STAGED',
      parsedCount: 2,
      createdAt: new Date().toISOString(),
      stagingItems: [
        {
          id: `stg_${Date.now()}_1`,
          title: `${tool}: Strict Transport Security (HSTS) Header Missing`,
          owaspCategory: 'A02:2021',
          cweId: 'CWE-523',
          cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N',
          estimatedSeverity: Severity.LOW,
          affectedEndpoint: 'https://portal.fintrust.example/dashboard',
          triageStatus: StagingTriageStatus.NEW,
        },
        {
          id: `stg_${Date.now()}_2`,
          title: `${tool}: Legacy TLS 1.1 Supported on Edge Gateway`,
          owaspCategory: 'A02:2021',
          cweId: 'CWE-327',
          cvssVector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N',
          estimatedSeverity: Severity.MEDIUM,
          affectedEndpoint: '203.0.113.42:443',
          triageStatus: StagingTriageStatus.DUPLICATE,
          matchedFinding: { id: 'fnd_demo_003', findingCode: 'VULN-003', title: 'Legacy TLS 1.1', severity: Severity.MEDIUM },
        },
      ],
    };
    demoState.imports.unshift(staged);
    return staged as T;
  }

  // Reports & Shared Links
  if (cleanPath.endsWith('/reports/live')) return buildReportPayload('Live Draft') as T;
  if (cleanPath.endsWith('/reports/snapshots') && method === 'GET') return demoState.snapshots as T;
  if (cleanPath.endsWith('/reports/snapshots') && method === 'POST') {
    const shareToken = body?.enableShareLink ? `demo-${Math.random().toString(36).slice(2, 10)}` : null;
    const snap = {
      id: `snap_${Date.now()}`,
      versionLabel: body?.versionLabel ?? 'v1.1',
      reportType: body?.reportType ?? 'FULL',
      classification: 'TLP_AMBER',
      shareToken,
      passcode: body?.passcode ?? null,
      expiresAt: new Date(Date.now() + 14 * 86400_000).toISOString(),
      revokedAt: null,
      createdAt: new Date().toISOString(),
    };
    demoState.snapshots.unshift(snap);
    return { snapshotId: snap.id, shareToken } as T;
  }

  const sharedMeta = /\/shared-reports\/([^/]+)\/meta$/.exec(cleanPath);
  if (sharedMeta) {
    const snap = demoState.snapshots.find((s) => s.shareToken === sharedMeta[1]) ?? demoState.snapshots[0];
    return {
      snapshotId: snap.id,
      versionLabel: snap.versionLabel,
      reportType: snap.reportType,
      classification: snap.classification,
      assessmentTitle: 'FinTrust Customer Portal & Open Banking API Security Assessment',
      organizationName: 'FinTrust Digital Banking',
      requiresPasscode: Boolean(snap.passcode),
      locked: false,
      expiresAt: snap.expiresAt,
    } as T;
  }

  const sharedUnlock = /\/shared-reports\/([^/]+)\/unlock$/.exec(cleanPath);
  if (sharedUnlock) {
    const snap = demoState.snapshots.find((s) => s.shareToken === sharedUnlock[1]) ?? demoState.snapshots[0];
    if (snap.passcode && body?.passcode !== snap.passcode) {
      throw new Error('Invalid passcode (Demo Passcode: 246810)');
    }
    return {
      snapshotId: snap.id,
      versionLabel: snap.versionLabel,
      reportType: snap.reportType,
      classification: snap.classification,
      payload: buildReportPayload(snap.versionLabel),
    } as T;
  }

  return {} as T;
}
