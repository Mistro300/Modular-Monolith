import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { ReportType } from '@prisma/client';
import DOMPurify from 'isomorphic-dompurify';

const execFileAsync = promisify(execFile);

export interface PrintableReportPayload {
  assessmentTitle: string;
  organizationName: string;
  organizationIndustry?: string | null;
  classification: string;
  methodology: string;
  scopeSummary: string;
  executiveSummary: string;
  startDate: string;
  endDate?: string | null;
  versionLabel: string;
  generatedAt: string;
  team: Array<{ name: string; role: string }>;
  summaryCounts: Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO', number>;
  avgCvssScore: number;
  maxCvssScore: number;
  remediationProgress: number;
  findings: Array<{
    findingCode: string;
    title: string;
    owaspCategory: string;
    cweId?: string | null;
    cvssVector: string;
    finalScore: number;
    severity: string;
    status: string;
    remediationHorizon: string;
    description: string;
    businessImpact: string;
    remediation: string;
    affectedAssets: Array<{ identifier: string; endpoint?: string | null }>;
    evidences: Array<{
      type: string;
      caption?: string | null;
      contentText?: string | null;
      dataUri?: string | null;
      exifStripped?: boolean;
      isRedacted?: boolean;
    }>;
  }>;
}

function escapeHtml(raw: string | null | undefined): string {
  const clean = DOMPurify.sanitize(String(raw ?? ''), {
    ALLOWED_TAGS: [],
    ALLOWED_ATTR: [],
    KEEP_CONTENT: true,
  });
  return clean
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function severityBadgeStyle(sev: string): string {
  switch (sev) {
    case 'CRITICAL':
      return 'background:#991B1B;color:#FFFFFF;';
    case 'HIGH':
      return 'background:#FFEDD5;color:#C2410C;border:1px solid #FDBA74;';
    case 'MEDIUM':
      return 'background:#FEF3C7;color:#92400E;border:1px solid #FDE047;';
    case 'LOW':
      return 'background:#E0F2FE;color:#0369A1;border:1px solid #7DD3FC;';
    default:
      return 'background:#F1F5F9;color:#475569;border:1px solid #CBD5E1;';
  }
}

/**
 * Builds a 100% self-contained, sanitized Light-Print HTML bundle (zero external network URLs,
 * Base64-embedded EXIF-stripped screenshots, animation: false) and renders A4 PDF either via:
 *   1) Air-gapped Docker Playwright Spool (`--network=none` container) if active, or
 *   2) Sandboxed local headless Chromium/Edge fallback with `--disable-javascript` in dev.
 */
@Injectable()
export class PdfBuilderService {
  private readonly logger = new Logger(PdfBuilderService.name);
  private readonly spoolDir: string;

  constructor(private readonly config: ConfigService) {
    this.spoolDir = this.config.get<string>('PDF_SPOOL_DIR') ?? './.local-pdf-spool';
  }

  buildSelfContainedHtml(
    payload: PrintableReportPayload,
    options: { reportType: ReportType; includeInfo: boolean; includeRawPoc: boolean },
  ): string {
    const filteredFindings = payload.findings.filter(
      (f) => options.includeInfo || f.severity !== 'INFO',
    );

    const immediate = filteredFindings.filter((f) => f.remediationHorizon === 'IMMEDIATE_24_72H');
    const shortTerm = filteredFindings.filter((f) => f.remediationHorizon === 'SHORT_TERM');
    const longTerm = filteredFindings.filter((f) => f.remediationHorizon === 'LONG_TERM');

    const showExec = options.reportType === ReportType.FULL || options.reportType === ReportType.EXECUTIVE;
    const showTech = options.reportType === ReportType.FULL || options.reportType === ReportType.TECHNICAL;

    const classificationBadge =
      payload.classification === 'TLP_AMBER'
        ? `<span style="background:#FEF3C7;color:#B45309;padding:4px 10px;border-radius:4px;font-weight:700;font-family:Consolas,monospace;font-size:10pt;">TLP:AMBER</span>`
        : `<span style="background:#FFF1F2;color:#881337;padding:4px 10px;border-radius:4px;font-weight:700;font-family:Consolas,monospace;font-size:10pt;">CONFIDENTIAL</span>`;

    const summaryRowsHtml = filteredFindings
      .map(
        (f) => `
      <tr>
        <td style="font-family:Consolas,monospace;font-weight:700;color:#1E3A5F;">${escapeHtml(f.findingCode)}</td>
        <td><strong>${escapeHtml(f.title)}</strong></td>
        <td style="font-family:Consolas,monospace;">${escapeHtml(f.owaspCategory)}</td>
        <td style="font-family:Consolas,monospace;font-weight:700;">${f.finalScore.toFixed(1)}</td>
        <td><span style="padding:2px 8px;border-radius:4px;font-size:8.5pt;font-weight:700;${severityBadgeStyle(f.severity)}">${escapeHtml(f.severity)}</span></td>
        <td>${escapeHtml(f.status)}</td>
      </tr>`,
      )
      .join('');

    const techFindingsHtml = filteredFindings
      .map((f) => {
        const assetsHtml = f.affectedAssets
          .map(
            (a) =>
              `<li style="font-family:Consolas,monospace;font-size:9pt;">${escapeHtml(a.identifier)}${a.endpoint ? ` — ${escapeHtml(a.endpoint)}` : ''}</li>`,
          )
          .join('');

        const evidencesHtml = options.includeRawPoc
          ? f.evidences
              .map((ev, idx) => {
                if (ev.type === 'SCREENSHOT' && ev.dataUri && ev.dataUri.startsWith('data:image/png;base64,')) {
                  return `
                  <figure style="margin:8px 0;padding:8px;border:1px solid #DCE2EA;border-radius:6px;background:#F6F7F9;break-inside:avoid;">
                    <figcaption style="font-size:8.5pt;font-weight:600;color:#475569;margin-bottom:6px;">
                      Evidence #${idx + 1}: ${escapeHtml(ev.caption || 'Screenshot')} ${ev.exifStripped ? '(EXIF Stripped)' : ''}
                    </figcaption>
                    <img src="${ev.dataUri}" alt="${escapeHtml(ev.caption || 'Evidence')}" style="max-width:100%;max-height:300px;object-fit:contain;border-radius:4px;" />
                  </figure>`;
                }
                return `
                <div style="margin:8px 0;padding:8px 10px;border:1px solid #DCE2EA;border-radius:6px;background:#F6F7F9;break-inside:avoid;">
                  <div style="font-size:8.5pt;font-weight:700;color:#1E3A5F;margin-bottom:4px;">
                    Evidence #${idx + 1}: ${escapeHtml(ev.caption || ev.type)} ${ev.isRedacted ? '[REDACTED]' : ''}
                  </div>
                  <pre style="margin:0;white-space:pre-wrap;word-break:break-word;font-family:Consolas,monospace;font-size:8.5pt;color:#0F172A;">${escapeHtml(ev.contentText)}</pre>
                </div>`;
              })
              .join('')
          : '';

        return `
        <article class="finding-card">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;border-bottom:1px solid #DCE2EA;padding-bottom:8px;margin-bottom:10px;">
            <div>
              <div style="font-family:Consolas,monospace;font-size:9pt;color:#475569;">
                <strong style="color:#1E3A5F;">${escapeHtml(f.findingCode)}</strong> · ${escapeHtml(f.owaspCategory)} ${f.cweId ? `· ${escapeHtml(f.cweId)}` : ''}
              </div>
              <h3 style="margin:4px 0 0 0;font-size:12pt;color:#0F172A;">${escapeHtml(f.title)}</h3>
            </div>
            <span style="padding:4px 10px;border-radius:5px;font-size:9pt;font-weight:700;${severityBadgeStyle(f.severity)}">
              ${f.finalScore.toFixed(1)} ${escapeHtml(f.severity)}
            </span>
          </div>

          <div style="background:#EEF1F5;padding:6px 10px;border-radius:4px;font-family:Consolas,monospace;font-size:8.5pt;color:#0F172A;margin-bottom:10px;">
            ${escapeHtml(f.cvssVector)}
          </div>

          ${assetsHtml ? `<div style="margin-bottom:8px;"><strong style="font-size:9pt;color:#1E3A5F;">Affected Assets:</strong><ul style="margin:4px 0 0 18px;padding:0;">${assetsHtml}</ul></div>` : ''}

          <div style="margin-bottom:8px;"><strong style="font-size:9pt;color:#1E3A5F;">Technical Description:</strong><p style="margin:3px 0 0 0;white-space:pre-wrap;">${escapeHtml(f.description)}</p></div>
          <div style="margin-bottom:8px;"><strong style="font-size:9pt;color:#1E3A5F;">Business Impact:</strong><p style="margin:3px 0 0 0;white-space:pre-wrap;">${escapeHtml(f.businessImpact)}</p></div>
          ${evidencesHtml}
          <div style="margin-top:8px;padding-top:8px;border-top:1px dashed #DCE2EA;"><strong style="font-size:9pt;color:#047857;">Recommended Remediation:</strong><p style="margin:3px 0 0 0;white-space:pre-wrap;">${escapeHtml(f.remediation)}</p></div>
        </article>`;
      })
      .join('');

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline';" />
  <title>${escapeHtml(payload.assessmentTitle)}</title>
  <style>
    @page { size: A4 portrait; margin: 18mm 14mm 18mm 14mm; }
    * { box-sizing: border-box; animation: none !important; transition: none !important; -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }
    body { font-family: "Segoe UI", Arial, sans-serif; color: #0F172A; background: #FFFFFF; font-size: 9.8pt; line-height: 1.55; margin: 0; }
    .cover { min-height: 240mm; display: flex; flex-direction: column; justify-content: space-between; border-top: 8px solid #1E3A5F; padding-top: 24px; break-after: page; page-break-after: always; }
    h2 { font-size: 13pt; color: #1E3A5F; border-bottom: 2px solid #1E3A5F; padding-bottom: 4px; margin: 20px 0 10px 0; break-after: avoid; }
    .kpi-row { display: flex; gap: 10px; margin: 12px 0; break-inside: avoid; }
    .kpi-box { flex: 1; border: 1px solid #DCE2EA; border-radius: 6px; padding: 10px; text-align: center; background: #F6F7F9; }
    table { width: 100%; border-collapse: collapse; font-size: 8.8pt; margin: 10px 0; }
    thead { display: table-header-group; }
    th { background: #1E3A5F; color: #FFFFFF; text-align: left; padding: 7px 8px; }
    td { border: 1px solid #DCE2EA; padding: 6px 8px; vertical-align: top; }
    tr { break-inside: avoid; }
    .finding-card { border: 1px solid #DCE2EA; border-left: 4px solid #1E3A5F; border-radius: 6px; padding: 12px 14px; margin-bottom: 14px; break-inside: avoid; }
  </style>
</head>
<body>
  <section class="cover">
    <div>
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:32px;">
        <span style="font-family:Consolas,monospace;font-weight:700;color:#1E3A5F;font-size:11pt;">VULNOPS AUDIT REPORT</span>
        ${classificationBadge}
      </div>
      <p style="font-size:10pt;color:#475569;text-transform:uppercase;letter-spacing:1px;margin:0;">Security Assessment Report (${escapeHtml(options.reportType)})</p>
      <h1 style="font-size:22pt;color:#0F172A;margin:10px 0 12px 0;line-height:1.25;">${escapeHtml(payload.assessmentTitle)}</h1>
      <p style="font-size:12pt;color:#1E3A5F;font-weight:600;margin:0;">Prepared for: ${escapeHtml(payload.organizationName)}</p>
    </div>

    <div style="border:1px solid #DCE2EA;border-radius:8px;padding:16px;background:#F6F7F9;">
      <table style="margin:0;">
        <tr><td style="width:30%;font-weight:700;">Version</td><td style="font-family:Consolas,monospace;">${escapeHtml(payload.versionLabel)}</td></tr>
        <tr><td style="font-weight:700;">Methodology</td><td>${escapeHtml(payload.methodology)}</td></tr>
        <tr><td style="font-weight:700;">Assessment Period</td><td>${escapeHtml(payload.startDate.slice(0, 10))}${payload.endDate ? ` to ${escapeHtml(payload.endDate.slice(0, 10))}` : ''}</td></tr>
        <tr><td style="font-weight:700;">Generated At</td><td style="font-family:Consolas,monospace;">${escapeHtml(payload.generatedAt)}</td></tr>
        <tr><td style="font-weight:700;">Assessment Team</td><td>${payload.team.map((m) => `${escapeHtml(m.name)} (${escapeHtml(m.role)})`).join(', ')}</td></tr>
      </table>
    </div>
  </section>

  ${
    showExec
      ? `
  <section>
    <h2>1. Executive Summary</h2>
    <p>${escapeHtml(payload.executiveSummary)}</p>
    <div class="kpi-row">
      <div class="kpi-box"><div style="font-size:8pt;color:#991B1B;font-weight:700;">CRITICAL</div><div style="font-size:18pt;font-weight:800;color:#991B1B;">${payload.summaryCounts.CRITICAL}</div></div>
      <div class="kpi-box"><div style="font-size:8pt;color:#C2410C;font-weight:700;">HIGH</div><div style="font-size:18pt;font-weight:800;color:#C2410C;">${payload.summaryCounts.HIGH}</div></div>
      <div class="kpi-box"><div style="font-size:8pt;color:#92400E;font-weight:700;">MEDIUM</div><div style="font-size:18pt;font-weight:800;color:#92400E;">${payload.summaryCounts.MEDIUM}</div></div>
      <div class="kpi-box"><div style="font-size:8pt;color:#0369A1;font-weight:700;">LOW</div><div style="font-size:18pt;font-weight:800;color:#0369A1;">${payload.summaryCounts.LOW}</div></div>
      <div class="kpi-box"><div style="font-size:8pt;color:#475569;font-weight:700;">INFO</div><div style="font-size:18pt;font-weight:800;color:#475569;">${payload.summaryCounts.INFO}</div></div>
    </div>

    <h2>2. Prioritized Remediation Roadmap</h2>
    <ul>
      <li><strong>Immediate (24–72 Hours):</strong> ${immediate.map((f) => `${escapeHtml(f.findingCode)} (${escapeHtml(f.title)})`).join('; ') || 'None'}</li>
      <li><strong>Short-Term (1–4 Weeks):</strong> ${shortTerm.map((f) => `${escapeHtml(f.findingCode)} (${escapeHtml(f.title)})`).join('; ') || 'None'}</li>
      <li><strong>Long-Term Hardening:</strong> ${longTerm.map((f) => `${escapeHtml(f.findingCode)} (${escapeHtml(f.title)})`).join('; ') || 'None'}</li>
    </ul>

    <h2>3. Findings Summary Table</h2>
    <table>
      <thead><tr><th>Code</th><th>Finding Title</th><th>OWASP</th><th>CVSS</th><th>Severity</th><th>Status</th></tr></thead>
      <tbody>${summaryRowsHtml}</tbody>
    </table>
  </section>`
      : ''
  }

  ${
    showTech
      ? `
  <section style="break-before:page;page-break-before:always;">
    <h2>4. Technical Findings Breakdown</h2>
    ${techFindingsHtml}
  </section>`
      : ''
  }

  <section style="break-inside:avoid;">
    <h2>5. Technical Appendix — Scope &amp; Methodology</h2>
    <p><strong>Scope:</strong> ${escapeHtml(payload.scopeSummary)}</p>
    <p><strong>CVSS v3.1 Severity Rating Scale:</strong> Critical (9.0–10.0) · High (7.0–8.9) · Medium (4.0–6.9) · Low (0.1–3.9) · Informational (0.0).</p>
  </section>
</body>
</html>`;
  }

  async renderHtmlToPdfBuffer(selfContainedHtml: string): Promise<Buffer> {
    // Path 1: Try air-gapped Docker Playwright Spool if mounted & worker responds within 6s
    const spoolPdf = await this.tryRenderViaAirGappedSpool(selfContainedHtml);
    if (spoolPdf) return spoolPdf;

    // Path 2: Local hardened headless browser fallback (Edge/Chrome with offline/no-js)
    const browserExe = await this.findLocalChromiumExecutable();
    if (!browserExe) {
      throw new Error(
        'Neither air-gapped Docker pdf-renderer nor local Chromium/Edge executable is available for PDF export',
      );
    }

    const jobDir = await fs.mkdtemp(path.join(os.tmpdir(), 'vulnops-pdf-'));
    const htmlPath = path.join(jobDir, 'report.html');
    const pdfPath = path.join(jobDir, 'report.pdf');
    const profileDir = path.join(jobDir, 'profile');

    try {
      await fs.writeFile(htmlPath, selfContainedHtml, 'utf8');
      const fileUri = `file:///${htmlPath.replace(/\\/g, '/').replace(/ /g, '%20')}`;

      await execFileAsync(
        browserExe,
        [
          '--headless=new',
          '--disable-gpu',
          '--no-first-run',
          '--disable-javascript',
          '--no-pdf-header-footer',
          `--user-data-dir=${profileDir}`,
          `--print-to-pdf=${pdfPath}`,
          fileUri,
        ],
        { timeout: 30_000 },
      );

      return await fs.readFile(pdfPath);
    } finally {
      await fs.rm(jobDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  private async tryRenderViaAirGappedSpool(html: string): Promise<Buffer | null> {
    const inDir = path.join(this.spoolDir, 'in');
    const outDir = path.join(this.spoolDir, 'out');
    try {
      await fs.access(inDir);
      await fs.access(outDir);
    } catch {
      return null;
    }

    const jobId = `pdf_${crypto.randomBytes(8).toString('hex')}`;
    const tmpIn = path.join(inDir, `${jobId}.tmp`);
    const finalIn = path.join(inDir, `${jobId}.html`);
    const finalOut = path.join(outDir, `${jobId}.pdf`);

    try {
      await fs.writeFile(tmpIn, html, 'utf8');
      await fs.rename(tmpIn, finalIn);

      for (let i = 0; i < 12; i++) {
        await new Promise((r) => setTimeout(r, 500));
        try {
          const pdfBuf = await fs.readFile(finalOut);
          await fs.unlink(finalOut).catch(() => {});
          return pdfBuf;
        } catch {}
      }
      // Worker not running on spool -> clean up and fall back
      await fs.unlink(finalIn).catch(() => {});
      return null;
    } catch (err) {
      this.logger.warn(`Spool PDF render unavailable, using local fallback: ${err}`);
      return null;
    }
  }

  private async findLocalChromiumExecutable(): Promise<string | null> {
    const candidates = [
      'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
      'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
      'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
      'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
      '/usr/bin/chromium',
      '/usr/bin/google-chrome',
    ];
    for (const p of candidates) {
      try {
        await fs.access(p);
        return p;
      } catch {}
    }
    return null;
  }
}
