import crypto from 'node:crypto';
import {
  ForbiddenException,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import {
  EvidenceType,
  FindingStatus,
  Prisma,
  ReportType,
  Severity,
} from '@prisma/client';
import { OWASP_TOP_10_2021 } from '@vulnops/shared-types';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { PasswordService } from '../auth/crypto/password.service';
import { AuthenticatedPrincipal } from '../auth/decorators/auth.decorators';
import { StorageService } from '../storage/storage.service';
import { ExportPdfOptionsDto, PublishSnapshotDto } from './dto/reporting.dto';
import { PdfBuilderService, PrintableReportPayload } from './pdf-builder.service';

const MAX_PASSCODE_ATTEMPTS = 5;

@Injectable()
export class ReportingService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly passwordService: PasswordService,
    private readonly storage: StorageService,
    private readonly pdfBuilder: PdfBuilderService,
  ) {}

  async getDashboardAnalytics(
    assessmentId: string,
    filters: { status?: FindingStatus; assetId?: string } = {},
  ) {
    const assessment = await this.prisma.assessment.findUnique({
      where: { id: assessmentId },
      include: {
        organization: { select: { id: true, name: true, industry: true } },
        assets: true,
        findings: {
          where: {
            ...(filters.status ? { status: filters.status } : {}),
            ...(filters.assetId ? { assets: { some: { assetId: filters.assetId } } } : {}),
          },
          include: {
            assets: { include: { asset: true } },
          },
          orderBy: [{ finalScore: 'desc' }, { findingCode: 'asc' }],
        },
      },
    });

    if (!assessment) {
      throw new NotFoundException('Assessment not found');
    }

    const severityCounts: Record<Severity, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0,
    };

    const owaspMap = new Map<string, number>();
    for (const cat of OWASP_TOP_10_2021) {
      owaspMap.set(cat.code, 0);
    }

    const severityVsStatus: Record<Severity, { open: number; closed: number }> = {
      CRITICAL: { open: 0, closed: 0 },
      HIGH: { open: 0, closed: 0 },
      MEDIUM: { open: 0, closed: 0 },
      LOW: { open: 0, closed: 0 },
      INFO: { open: 0, closed: 0 },
    };

    const assetStatsMap = new Map<
      string,
      {
        assetId: string;
        identifier: string;
        assetType: string;
        total: number;
        critical: number;
        high: number;
        maxCvss: number;
      }
    >();

    let scoreSum = 0;
    let maxCvssScore = 0;
    let closedCount = 0;

    for (const f of assessment.findings) {
      severityCounts[f.severity]++;
      const score = Number(f.finalScore);
      scoreSum += score;
      if (score > maxCvssScore) maxCvssScore = score;

      const isClosed =
        f.status === FindingStatus.RESOLVED || f.status === FindingStatus.ACCEPTED_RISK;
      if (isClosed) {
        closedCount++;
        severityVsStatus[f.severity].closed++;
      } else {
        severityVsStatus[f.severity].open++;
      }

      owaspMap.set(f.owaspCategory, (owaspMap.get(f.owaspCategory) ?? 0) + 1);

      for (const fa of f.assets) {
        const current = assetStatsMap.get(fa.assetId) ?? {
          assetId: fa.assetId,
          identifier: fa.asset.identifier,
          assetType: fa.asset.assetType,
          total: 0,
          critical: 0,
          high: 0,
          maxCvss: 0,
        };
        current.total++;
        if (f.severity === Severity.CRITICAL) current.critical++;
        if (f.severity === Severity.HIGH) current.high++;
        if (score > current.maxCvss) current.maxCvss = score;
        assetStatsMap.set(fa.assetId, current);
      }
    }

    const totalFindings = assessment.findings.length;
    const avgCvssScore =
      totalFindings > 0 ? Number((scoreSum / totalFindings).toFixed(1)) : 0;
    const remediationProgress =
      totalFindings > 0 ? Math.round((closedCount / totalFindings) * 100) : 100;

    // Weighted Risk Posture Index (0 - 100) based on OPEN findings
    const openWeighted =
      severityVsStatus.CRITICAL.open * 30 +
      severityVsStatus.HIGH.open * 18 +
      severityVsStatus.MEDIUM.open * 8 +
      severityVsStatus.LOW.open * 3;
    const overallRiskScore = Math.min(100, openWeighted);
    const overallRiskLabel =
      overallRiskScore >= 70
        ? 'CRITICAL'
        : overallRiskScore >= 40
          ? 'HIGH'
          : overallRiskScore >= 15
            ? 'MODERATE'
            : 'LOW';

    return {
      assessment: {
        id: assessment.id,
        title: assessment.title,
        classification: assessment.classification,
        status: assessment.status,
        organization: assessment.organization,
      },
      assets: assessment.assets.map((a) => ({
        id: a.id,
        identifier: a.identifier,
        assetType: a.assetType,
      })),
      kpis: {
        totalFindings,
        severityCounts,
        avgCvssScore,
        maxCvssScore,
        remediationProgress,
        overallRiskScore,
        overallRiskLabel,
      },
      owaspCoverage: OWASP_TOP_10_2021.map((cat) => ({
        code: cat.code,
        nameEn: cat.nameEn,
        nameAr: cat.nameAr,
        count: owaspMap.get(cat.code) ?? 0,
      })),
      severityVsStatus,
      topVulnerableAssets: [...assetStatsMap.values()].sort(
        (a, b) => b.maxCvss - a.maxCvss || b.total - a.total,
      ),
      priorityFindings: assessment.findings
        .filter((f) => f.severity === Severity.CRITICAL || f.severity === Severity.HIGH)
        .slice(0, 8)
        .map((f) => ({
          id: f.id,
          findingCode: f.findingCode,
          title: f.title,
          owaspCategory: f.owaspCategory,
          finalScore: Number(f.finalScore),
          severity: f.severity,
          status: f.status,
          remediationHorizon: f.remediationHorizon,
        })),
    };
  }

  async buildLiveReportPayload(
    assessmentId: string,
    embedImagesAsBase64 = false,
  ): Promise<PrintableReportPayload> {
    const assessment = await this.prisma.assessment.findUnique({
      where: { id: assessmentId },
      include: {
        organization: true,
        members: {
          include: { user: { select: { fullName: true } } },
          orderBy: { assignedAt: 'asc' },
        },
        findings: {
          include: {
            assets: { include: { asset: true } },
            evidences: { orderBy: { sortOrder: 'asc' } },
          },
          orderBy: [{ finalScore: 'desc' }, { findingCode: 'asc' }],
        },
      },
    });

    if (!assessment) {
      throw new NotFoundException('Assessment not found');
    }

    const summaryCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    let sum = 0;
    let max = 0;
    let closed = 0;

    const findingsPayload = await Promise.all(
      assessment.findings.map(async (f) => {
        summaryCounts[f.severity]++;
        const score = Number(f.finalScore);
        sum += score;
        if (score > max) max = score;
        if (f.status === FindingStatus.RESOLVED || f.status === FindingStatus.ACCEPTED_RISK) {
          closed++;
        }

        const evidences = await Promise.all(
          f.evidences.map(async (ev) => {
            let dataUri: string | null = null;
            if (ev.type === EvidenceType.SCREENSHOT && ev.fileStorageKey) {
              try {
                if (embedImagesAsBase64) {
                  const buf = await this.storage.getEvidenceObjectBuffer(ev.fileStorageKey);
                  dataUri = `data:image/png;base64,${buf.toString('base64')}`;
                } else {
                  dataUri = await this.storage.getSignedEvidenceUrl(ev.fileStorageKey);
                }
              } catch {
                dataUri = null;
              }
            }
            return {
              type: ev.type,
              caption: ev.caption,
              contentText: ev.contentText,
              dataUri,
              exifStripped: ev.exifStripped,
              isRedacted: ev.isRedacted,
            };
          }),
        );

        return {
          findingCode: f.findingCode,
          title: f.title,
          owaspCategory: f.owaspCategory,
          cweId: f.cweId,
          cvssVector: f.cvssVector,
          finalScore: score,
          severity: f.severity,
          status: f.status,
          remediationHorizon: f.remediationHorizon,
          description: f.description,
          businessImpact: f.businessImpact,
          remediation: f.remediation,
          affectedAssets: f.assets.map((fa) => ({
            identifier: fa.asset.identifier,
            endpoint: fa.affectedEndpoint,
          })),
          evidences,
        };
      }),
    );

    const total = assessment.findings.length;
    return {
      assessmentTitle: assessment.title,
      organizationName: assessment.organization.name,
      organizationIndustry: assessment.organization.industry,
      classification: assessment.classification,
      methodology: assessment.methodology,
      scopeSummary: assessment.scopeSummary,
      executiveSummary:
        assessment.executiveSummary ??
        `This report summarizes ${total} security finding(s) evaluated under ${assessment.methodology}.`,
      startDate: assessment.startDate.toISOString(),
      endDate: assessment.endDate?.toISOString() ?? null,
      versionLabel: 'Live Draft',
      generatedAt: new Date().toISOString(),
      team: assessment.members
        .filter((m) => m.projectRole !== 'CLIENT_VIEWER')
        .map((m) => ({ name: m.user.fullName, role: m.projectRole })),
      summaryCounts,
      avgCvssScore: total > 0 ? Number((sum / total).toFixed(1)) : 0,
      maxCvssScore: max,
      remediationProgress: total > 0 ? Math.round((closed / total) * 100) : 100,
      findings: findingsPayload,
    };
  }

  async listSnapshots(assessmentId: string) {
    return this.prisma.reportSnapshot.findMany({
      where: { assessmentId },
      select: {
        id: true,
        versionLabel: true,
        reportType: true,
        classification: true,
        pdfStorageKey: true,
        expiresAt: true,
        revokedAt: true,
        failedAttempts: true,
        createdAt: true,
        createdBy: { select: { id: true, fullName: true } },
      },
      orderBy: { createdAt: 'desc' },
    });
  }

  async publishSnapshot(
    assessmentId: string,
    dto: PublishSnapshotDto,
    actor: AuthenticatedPrincipal,
  ) {
    const payload = await this.buildLiveReportPayload(assessmentId, true);
    payload.versionLabel = dto.versionLabel.trim();

    let rawShareToken: string | null = null;
    let shareTokenHash: string | null = null;
    let passcodeHash: string | null = null;

    if (dto.enableShareLink) {
      rawShareToken = crypto.randomBytes(24).toString('base64url');
      shareTokenHash = this.sha256(rawShareToken);
      if (dto.passcode) {
        passcodeHash = await this.passwordService.hash(dto.passcode);
      }
    }

    const snapshot = await this.prisma.reportSnapshot.create({
      data: {
        assessmentId,
        versionLabel: dto.versionLabel.trim(),
        reportType: dto.reportType ?? ReportType.FULL,
        classification: dto.classification ?? (payload.classification as any),
        frozenPayloadJson: payload as unknown as Prisma.InputJsonValue,
        shareTokenHash,
        passcodeHash,
        expiresAt: dto.expiresAt
          ? new Date(dto.expiresAt)
          : dto.enableShareLink
            ? new Date(Date.now() + 14 * 24 * 60 * 60 * 1000)
            : null,
        createdById: actor.sub,
      },
    });

    await this.audit.log({
      actorId: actor.sub,
      action: 'REPORT_SNAPSHOT_PUBLISHED',
      entityType: 'ReportSnapshot',
      entityId: snapshot.id,
      metadata: {
        assessmentId,
        versionLabel: snapshot.versionLabel,
        reportType: snapshot.reportType,
        shareEnabled: Boolean(rawShareToken),
        passcodeProtected: Boolean(passcodeHash),
      },
    });

    return {
      snapshotId: snapshot.id,
      versionLabel: snapshot.versionLabel,
      reportType: snapshot.reportType,
      classification: snapshot.classification,
      expiresAt: snapshot.expiresAt,
      shareToken: rawShareToken,
    };
  }

  async revokeSnapshotShare(
    assessmentId: string,
    snapshotId: string,
    actor: AuthenticatedPrincipal,
  ) {
    const existing = await this.prisma.reportSnapshot.findFirst({
      where: { id: snapshotId, assessmentId },
    });
    if (!existing) {
      throw new NotFoundException('Snapshot not found');
    }

    await this.prisma.reportSnapshot.update({
      where: { id: snapshotId },
      data: { revokedAt: new Date() },
    });

    await this.audit.log({
      actorId: actor.sub,
      action: 'REPORT_SNAPSHOT_REVOKED',
      entityType: 'ReportSnapshot',
      entityId: snapshotId,
      metadata: { assessmentId },
    });

    return { revoked: true };
  }

  async exportPdfReport(
    assessmentId: string,
    options: ExportPdfOptionsDto,
    actor: AuthenticatedPrincipal,
    snapshotId?: string,
  ): Promise<{ buffer: Buffer; filename: string }> {
    let payload: PrintableReportPayload;
    if (snapshotId) {
      const snap = await this.prisma.reportSnapshot.findFirst({
        where: { id: snapshotId, assessmentId },
      });
      if (!snap) throw new NotFoundException('Report snapshot not found');
      const frozen = snap.frozenPayloadJson as unknown as PrintableReportPayload;
      payload = frozen.findings
        ? frozen
        : await this.buildLiveReportPayload(assessmentId, true);
    } else {
      payload = await this.buildLiveReportPayload(assessmentId, true);
    }

    const html = this.pdfBuilder.buildSelfContainedHtml(payload, {
      reportType: options.reportType ?? ReportType.FULL,
      includeInfo: options.includeInfo ?? true,
      includeRawPoc: options.includeRawPoc ?? true,
    });

    const buffer = await this.pdfBuilder.renderHtmlToPdfBuffer(html);

    if (snapshotId) {
      const pdfKey = await this.storage
        .saveReportPdf(assessmentId, snapshotId, buffer)
        .catch(() => null);
      if (pdfKey) {
        await this.prisma.reportSnapshot.update({
          where: { id: snapshotId },
          data: { pdfStorageKey: pdfKey },
        });
      }
    }

    await this.audit.log({
      actorId: actor.sub,
      action: 'REPORT_PDF_EXPORTED',
      entityType: 'Assessment',
      entityId: assessmentId,
      metadata: {
        snapshotId: snapshotId ?? 'live',
        reportType: options.reportType ?? ReportType.FULL,
        sizeBytes: buffer.length,
      },
    });

    const safeName = payload.organizationName.replace(/[^a-zA-Z0-9_-]/g, '_');
    return {
      buffer,
      filename: `${safeName}_Security_Report_${options.reportType ?? 'FULL'}.pdf`,
    };
  }

  // ==========================================
  // Public Shared Link Passcode Gate
  // ==========================================

  async getSharedReportMeta(rawToken: string) {
    const snap = await this.findActiveSnapshotByToken(rawToken);
    const frozen = snap.frozenPayloadJson as Record<string, any>;

    return {
      snapshotId: snap.id,
      versionLabel: snap.versionLabel,
      reportType: snap.reportType,
      classification: snap.classification,
      assessmentTitle: frozen.assessmentTitle ?? snap.assessment.title,
      organizationName: frozen.organizationName ?? snap.assessment.organization.name,
      requiresPasscode: Boolean(snap.passcodeHash),
      locked: snap.failedAttempts >= MAX_PASSCODE_ATTEMPTS,
      expiresAt: snap.expiresAt,
    };
  }

  async unlockSharedReport(
    rawToken: string,
    passcode: string | undefined,
    meta: { ipAddress?: string; userAgent?: string },
  ) {
    const snap = await this.findActiveSnapshotByToken(rawToken);

    if (snap.failedAttempts >= MAX_PASSCODE_ATTEMPTS) {
      throw new ForbiddenException(
        'This shared report link has been locked due to too many failed passcode attempts',
      );
    }

    if (snap.passcodeHash) {
      const valid = passcode
        ? await this.passwordService.verify(passcode, snap.passcodeHash)
        : false;
      if (!valid) {
        const updated = await this.prisma.reportSnapshot.update({
          where: { id: snap.id },
          data: { failedAttempts: { increment: 1 } },
        });
        await this.audit.log({
          action: 'SHARED_REPORT_UNLOCK_FAILED',
          entityType: 'ReportSnapshot',
          entityId: snap.id,
          ipAddress: meta.ipAddress,
          userAgent: meta.userAgent,
          metadata: { failedAttempts: updated.failedAttempts },
        });
        throw new UnauthorizedException(
          `Invalid passcode (${Math.max(0, MAX_PASSCODE_ATTEMPTS - updated.failedAttempts)} attempts remaining)`,
        );
      }

      if (snap.failedAttempts > 0) {
        await this.prisma.reportSnapshot.update({
          where: { id: snap.id },
          data: { failedAttempts: 0 },
        });
      }
    }

    await this.audit.log({
      action: 'SHARED_REPORT_ACCESSED',
      entityType: 'ReportSnapshot',
      entityId: snap.id,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
    });

    const frozen = snap.frozenPayloadJson as unknown as PrintableReportPayload;
    const payload = frozen.findings
      ? frozen
      : await this.buildLiveReportPayload(snap.assessmentId, false);

    return {
      snapshotId: snap.id,
      versionLabel: snap.versionLabel,
      reportType: snap.reportType,
      classification: snap.classification,
      payload,
    };
  }

  private async findActiveSnapshotByToken(rawToken: string) {
    const hash = this.sha256(rawToken.trim());
    const snap = await this.prisma.reportSnapshot.findUnique({
      where: { shareTokenHash: hash },
      include: {
        assessment: {
          include: { organization: { select: { name: true } } },
        },
      },
    });

    if (!snap) {
      throw new NotFoundException('Shared report link not found');
    }
    if (snap.revokedAt) {
      throw new ForbiddenException('This shared report link has been revoked');
    }
    if (snap.expiresAt && snap.expiresAt <= new Date()) {
      throw new ForbiddenException('This shared report link has expired');
    }
    return snap;
  }

  private sha256(val: string): string {
    return crypto.createHash('sha256').update(val).digest('hex');
  }
}
