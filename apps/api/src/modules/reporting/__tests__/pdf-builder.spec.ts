import { ConfigService } from '@nestjs/config';
import { ReportType } from '@prisma/client';
import { describe, expect, it } from 'vitest';
import { PdfBuilderService, PrintableReportPayload } from '../pdf-builder.service';

describe('Phase 4 Security Controls: Self-Contained Air-Gapped PDF HTML Builder', () => {
  const builder = new PdfBuilderService({ get: () => undefined } as unknown as ConfigService);

  const samplePayload: PrintableReportPayload = {
    assessmentTitle: 'FinTrust Security Audit <script>alert(1)</script>',
    organizationName: 'FinTrust Bank',
    classification: 'TLP_AMBER',
    methodology: 'OWASP_TOP_10_2021',
    scopeSummary: 'api.fintrust.example',
    executiveSummary: 'Executive summary text.',
    startDate: '2026-11-10T00:00:00Z',
    endDate: '2026-11-28T00:00:00Z',
    versionLabel: 'v1.0',
    generatedAt: '2026-12-01T00:00:00Z',
    team: [{ name: 'Nadia Hassan', role: 'LEAD_PENTESTER' }],
    summaryCounts: { CRITICAL: 1, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 1 },
    avgCvssScore: 4.9,
    maxCvssScore: 9.8,
    remediationProgress: 20,
    findings: [
      {
        findingCode: 'VULN-001',
        title: 'Critical Query Flaw',
        owaspCategory: 'A03:2021',
        cweId: 'CWE-89',
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        finalScore: 9.8,
        severity: 'CRITICAL',
        status: 'CONFIRMED',
        remediationHorizon: 'IMMEDIATE_24_72H',
        description: 'PoC payload <img src=http://169.254.169.254/latest/meta-data onerror=alert(1)>',
        businessImpact: 'High impact.',
        remediation: 'Use Prisma parameterized queries.',
        affectedAssets: [{ identifier: 'https://api.fintrust.example', endpoint: '/search' }],
        evidences: [
          {
            type: 'SCREENSHOT',
            caption: 'SSRF-safe embedded PNG',
            dataUri: 'data:image/png;base64,iVBORw0KGgo=',
            exifStripped: true,
          },
          {
            type: 'SCREENSHOT',
            caption: 'External URL must be dropped',
            dataUri: 'http://169.254.169.254/metadata.png',
          },
        ],
      },
      {
        findingCode: 'VULN-002',
        title: 'Informational Banner',
        owaspCategory: 'A05:2021',
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N',
        finalScore: 0.0,
        severity: 'INFO',
        status: 'ACCEPTED_RISK',
        remediationHorizon: 'LONG_TERM',
        description: 'Info note',
        businessImpact: 'Low',
        remediation: 'Disable banner',
        affectedAssets: [],
        evidences: [],
      },
    ],
  };

  it('enforces strict air-gapped CSP, escapes XSS, blocks external image URIs, and disables animations', () => {
    const html = builder.buildSelfContainedHtml(samplePayload, {
      reportType: ReportType.FULL,
      includeInfo: false,
      includeRawPoc: true,
    });

    expect(html).toContain("default-src 'none'; img-src data:; style-src 'unsafe-inline';");
    expect(html).toContain('animation: none !important');
    expect(html).not.toContain('<script>');
    expect(html).not.toContain('http://169.254.169.254/metadata.png');
    expect(html).toContain('data:image/png;base64,iVBORw0KGgo=');
    // INFO finding excluded when includeInfo = false
    expect(html).not.toContain('VULN-002');
    expect(html).toContain('VULN-001');
  });

  it('omits Technical Findings section when reportType is EXECUTIVE', () => {
    const execHtml = builder.buildSelfContainedHtml(samplePayload, {
      reportType: ReportType.EXECUTIVE,
      includeInfo: true,
      includeRawPoc: true,
    });
    expect(execHtml).toContain('1. Executive Summary');
    expect(execHtml).not.toContain('4. Technical Findings Breakdown');
  });
});
