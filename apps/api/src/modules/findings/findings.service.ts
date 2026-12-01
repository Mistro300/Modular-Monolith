import crypto from 'node:crypto';
import {
  BadRequestException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import {
  CvssVersion,
  EvidenceType,
  FindingStatus,
  Prisma,
  RemediationHorizon,
  RetestStatus,
  Severity,
} from '@prisma/client';
import { defaultCvssEngine } from '@vulnops/cvss-engine';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AuthenticatedPrincipal } from '../auth/decorators/auth.decorators';
import { StorageService } from '../storage/storage.service';
import {
  CreateFindingDto,
  EvidenceInputDto,
  RequestRetestDto,
  UpdateFindingDto,
  VerifyRetestDto,
} from './dto/findings.dto';
import { applyTrueRedaction, sanitizeRichMarkdown } from './security/redaction.util';

@Injectable()
export class FindingsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly storage: StorageService,
  ) {}

  async listFindings(
    assessmentId: string,
    filters: { severity?: Severity; status?: FindingStatus; owaspCategory?: string; search?: string },
  ) {
    return this.prisma.finding.findMany({
      where: {
        assessmentId,
        ...(filters.severity ? { severity: filters.severity } : {}),
        ...(filters.status ? { status: filters.status } : {}),
        ...(filters.owaspCategory ? { owaspCategory: filters.owaspCategory } : {}),
        ...(filters.search
          ? {
              OR: [
                { title: { contains: filters.search, mode: 'insensitive' } },
                { findingCode: { contains: filters.search, mode: 'insensitive' } },
                { cweId: { contains: filters.search, mode: 'insensitive' } },
              ],
            }
          : {}),
      },
      include: {
        assets: { include: { asset: true } },
        _count: { select: { evidences: true, retests: true } },
      },
      orderBy: [{ finalScore: 'desc' }, { findingCode: 'asc' }],
    });
  }

  async getFindingDetail(assessmentId: string, findingId: string) {
    const finding = await this.prisma.finding.findFirst({
      where: { id: findingId, assessmentId },
      include: {
        assets: { include: { asset: true } },
        evidences: { orderBy: { sortOrder: 'asc' } },
        retests: {
          orderBy: { requestedAt: 'desc' },
          include: {
            requestedBy: { select: { id: true, fullName: true } },
            verifiedBy: { select: { id: true, fullName: true } },
          },
        },
        template: { select: { id: true, slug: true, title: true } },
      },
    });

    if (!finding) {
      throw new NotFoundException('Finding not found in this assessment');
    }

    // Attach short-lived pre-signed URLs for private S3/MinIO screenshot evidence
    const enrichedEvidences = await Promise.all(
      finding.evidences.map(async (ev) => {
        if (ev.type === EvidenceType.SCREENSHOT && ev.fileStorageKey) {
          try {
            const signedUrl = await this.storage.getSignedEvidenceUrl(ev.fileStorageKey);
            return { ...ev, signedUrl };
          } catch {
            return { ...ev, signedUrl: null };
          }
        }
        return { ...ev, signedUrl: null };
      }),
    );

    return {
      ...finding,
      evidences: enrichedEvidences,
    };
  }

  async createFinding(
    assessmentId: string,
    dto: CreateFindingDto,
    actor: AuthenticatedPrincipal,
  ) {
    // 1. Server-Side CVSS Source of Truth Re-computation (never trust client score!)
    const cvss = this.computeServerCvss(dto.cvssVector);

    // 2. Auto-generate sequential finding code (VULN-001, VULN-002...)
    const findingCode = await this.generateNextFindingCode(assessmentId);

    // 3. Validate affected assets belong to this assessment (prevents IDOR across assessments)
    await this.assertAssetsBelongToAssessment(
      assessmentId,
      (dto.affectedAssets ?? []).map((a) => a.assetId),
    );

    const primaryEndpoint = dto.affectedAssets?.[0]?.affectedEndpoint ?? dto.title;
    const fingerprintHash = this.computeFingerprint(assessmentId, dto.title, dto.cweId, primaryEndpoint);

    const preparedEvidences = (dto.evidences ?? []).map((ev, index) =>
      this.prepareEvidenceData(ev, index),
    );

    const created = await this.prisma.finding.create({
      data: {
        assessmentId,
        findingCode,
        templateId: dto.templateId ?? null,
        createdById: actor.sub,
        title: dto.title.trim(),
        owaspCategory: dto.owaspCategory,
        owaspVersion: dto.owaspVersion ?? '2021',
        cweId: dto.cweId?.trim() ?? null,
        cvssVersion: CvssVersion.V3_1,
        cvssVector: cvss.vectorString,
        cvssBaseScore: cvss.baseScore.toFixed(1),
        cvssTemporalScore: cvss.temporalScore !== null ? cvss.temporalScore.toFixed(1) : null,
        cvssEnvScore: cvss.environmentalScore !== null ? cvss.environmentalScore.toFixed(1) : null,
        finalScore: cvss.finalScore.toFixed(1),
        severity: cvss.severity,
        status: dto.status ?? FindingStatus.DRAFT,
        remediationHorizon: dto.remediationHorizon ?? this.defaultHorizonForSeverity(cvss.severity),
        description: sanitizeRichMarkdown(dto.description),
        businessImpact: sanitizeRichMarkdown(dto.businessImpact),
        remediation: sanitizeRichMarkdown(dto.remediation),
        referencesJson: (dto.references ?? []) as Prisma.InputJsonValue,
        fingerprintHash,
        assets: {
          create: (dto.affectedAssets ?? []).map((a) => ({
            assetId: a.assetId,
            affectedEndpoint: a.affectedEndpoint?.trim() ?? null,
            parameterName: a.parameterName?.trim() ?? null,
          })),
        },
        evidences: {
          create: preparedEvidences,
        },
      },
      include: {
        assets: { include: { asset: true } },
        evidences: { orderBy: { sortOrder: 'asc' } },
      },
    });

    await this.audit.log({
      actorId: actor.sub,
      action: 'FINDING_CREATED',
      entityType: 'Finding',
      entityId: created.id,
      metadata: {
        assessmentId,
        findingCode: created.findingCode,
        cvssVector: created.cvssVector,
        finalScore: Number(created.finalScore),
        severity: created.severity,
      },
    });

    return created;
  }

  async updateFinding(
    assessmentId: string,
    findingId: string,
    dto: UpdateFindingDto,
    actor: AuthenticatedPrincipal,
  ) {
    const existing = await this.prisma.finding.findFirst({
      where: { id: findingId, assessmentId },
    });
    if (!existing) {
      throw new NotFoundException('Finding not found in this assessment');
    }

    const updateData: Prisma.FindingUpdateInput = {};

    if (dto.title !== undefined) updateData.title = dto.title.trim();
    if (dto.owaspCategory !== undefined) updateData.owaspCategory = dto.owaspCategory;
    if (dto.owaspVersion !== undefined) updateData.owaspVersion = dto.owaspVersion;
    if (dto.cweId !== undefined) updateData.cweId = dto.cweId?.trim() ?? null;
    if (dto.status !== undefined) updateData.status = dto.status;
    if (dto.remediationHorizon !== undefined) updateData.remediationHorizon = dto.remediationHorizon;
    if (dto.description !== undefined) updateData.description = sanitizeRichMarkdown(dto.description);
    if (dto.businessImpact !== undefined) updateData.businessImpact = sanitizeRichMarkdown(dto.businessImpact);
    if (dto.remediation !== undefined) updateData.remediation = sanitizeRichMarkdown(dto.remediation);
    if (dto.references !== undefined) updateData.referencesJson = dto.references as Prisma.InputJsonValue;

    let severityChanged: { from: Severity; to: Severity } | undefined;
    if (dto.cvssVector !== undefined) {
      const cvss = this.computeServerCvss(dto.cvssVector);
      updateData.cvssVector = cvss.vectorString;
      updateData.cvssBaseScore = cvss.baseScore.toFixed(1);
      updateData.cvssTemporalScore =
        cvss.temporalScore !== null ? cvss.temporalScore.toFixed(1) : null;
      updateData.cvssEnvScore =
        cvss.environmentalScore !== null ? cvss.environmentalScore.toFixed(1) : null;
      updateData.finalScore = cvss.finalScore.toFixed(1);
      updateData.severity = cvss.severity;
      if (cvss.severity !== existing.severity) {
        severityChanged = { from: existing.severity, to: cvss.severity };
      }
    }

    if (dto.affectedAssets !== undefined) {
      await this.assertAssetsBelongToAssessment(
        assessmentId,
        dto.affectedAssets.map((a) => a.assetId),
      );
    }

    const updated = await this.prisma.$transaction(async (tx) => {
      if (dto.affectedAssets !== undefined) {
        await tx.findingAsset.deleteMany({ where: { findingId } });
        if (dto.affectedAssets.length > 0) {
          await tx.findingAsset.createMany({
            data: dto.affectedAssets.map((a) => ({
              findingId,
              assetId: a.assetId,
              affectedEndpoint: a.affectedEndpoint?.trim() ?? null,
              parameterName: a.parameterName?.trim() ?? null,
            })),
          });
        }
      }

      if (dto.evidences !== undefined) {
        // Preserve screenshot records already uploaded if referenced by ID; replace text evidences cleanly
        const keepIds = dto.evidences.map((e) => e.id).filter((id): id is string => Boolean(id));
        await tx.findingEvidence.deleteMany({
          where: {
            findingId,
            ...(keepIds.length > 0 ? { id: { notIn: keepIds } } : {}),
          },
        });

        for (let idx = 0; idx < dto.evidences.length; idx++) {
          const ev = dto.evidences[idx];
          const prepared = this.prepareEvidenceData(ev, idx);
          if (ev.id) {
            await tx.findingEvidence.updateMany({
              where: { id: ev.id, findingId },
              data: {
                caption: prepared.caption,
                contentText: prepared.contentText,
                isRedacted: prepared.isRedacted,
                sortOrder: prepared.sortOrder,
              },
            });
          } else {
            await tx.findingEvidence.create({
              data: {
                findingId,
                ...prepared,
              },
            });
          }
        }
      }

      return tx.finding.update({
        where: { id: findingId },
        data: updateData,
        include: {
          assets: { include: { asset: true } },
          evidences: { orderBy: { sortOrder: 'asc' } },
        },
      });
    });

    await this.audit.log({
      actorId: actor.sub,
      action: severityChanged ? 'FINDING_SEVERITY_UPDATED' : 'FINDING_UPDATED',
      entityType: 'Finding',
      entityId: findingId,
      metadata: {
        assessmentId,
        findingCode: updated.findingCode,
        ...(severityChanged ? { severityChanged } : {}),
      },
    });

    return updated;
  }

  async uploadScreenshotEvidence(
    assessmentId: string,
    findingId: string,
    file: Express.Multer.File,
    caption: string | undefined,
    actor: AuthenticatedPrincipal,
  ) {
    const finding = await this.prisma.finding.findFirst({
      where: { id: findingId, assessmentId },
    });
    if (!finding) {
      throw new NotFoundException('Finding not found in this assessment');
    }

    const uploaded = await this.storage.uploadSanitizedScreenshot(
      assessmentId,
      findingId,
      file.buffer,
    );

    const count = await this.prisma.findingEvidence.count({ where: { findingId } });
    const created = await this.prisma.findingEvidence.create({
      data: {
        findingId,
        type: EvidenceType.SCREENSHOT,
        caption: caption?.trim() || file.originalname,
        fileStorageKey: uploaded.storageKey,
        exifStripped: true,
        isRedacted: false,
        sortOrder: count,
      },
    });

    const signedUrl = await this.storage.getSignedEvidenceUrl(uploaded.storageKey);

    await this.audit.log({
      actorId: actor.sub,
      action: 'EVIDENCE_SCREENSHOT_UPLOADED',
      entityType: 'FindingEvidence',
      entityId: created.id,
      metadata: {
        assessmentId,
        findingId,
        exifStripped: true,
        sizeBytes: uploaded.sizeBytes,
      },
    });

    return { ...created, signedUrl };
  }

  async reorderEvidences(
    assessmentId: string,
    findingId: string,
    orderedIds: string[],
  ) {
    const finding = await this.prisma.finding.findFirst({
      where: { id: findingId, assessmentId },
    });
    if (!finding) {
      throw new NotFoundException('Finding not found in this assessment');
    }

    await this.prisma.$transaction(
      orderedIds.map((id, idx) =>
        this.prisma.findingEvidence.updateMany({
          where: { id, findingId },
          data: { sortOrder: idx },
        }),
      ),
    );

    return this.prisma.findingEvidence.findMany({
      where: { findingId },
      orderBy: { sortOrder: 'asc' },
    });
  }

  async deleteEvidence(
    assessmentId: string,
    findingId: string,
    evidenceId: string,
    actor: AuthenticatedPrincipal,
  ) {
    const evidence = await this.prisma.findingEvidence.findFirst({
      where: { id: evidenceId, findingId, finding: { assessmentId } },
    });
    if (!evidence) {
      throw new NotFoundException('Evidence item not found');
    }

    if (evidence.fileStorageKey) {
      await this.storage.deleteEvidenceObject(evidence.fileStorageKey).catch(() => {});
    }

    await this.prisma.findingEvidence.delete({ where: { id: evidenceId } });

    await this.audit.log({
      actorId: actor.sub,
      action: 'EVIDENCE_DELETED',
      entityType: 'FindingEvidence',
      entityId: evidenceId,
      metadata: { assessmentId, findingId },
    });

    return { deleted: true };
  }

  /**
   * Retest Workflow Step 1:
   * Client Viewer or Pentester requests verification after remediation deployment.
   */
  async requestRetest(
    assessmentId: string,
    findingId: string,
    dto: RequestRetestDto,
    actor: AuthenticatedPrincipal,
  ) {
    const finding = await this.prisma.finding.findFirst({
      where: { id: findingId, assessmentId },
    });
    if (!finding) {
      throw new NotFoundException('Finding not found in this assessment');
    }

    const sanitizedNotes = applyTrueRedaction(dto.requestNotes, {
      autoRedactHeaders: true,
    }).text;

    const retest = await this.prisma.$transaction(async (tx) => {
      const created = await tx.findingRetest.create({
        data: {
          findingId,
          requestedById: actor.sub,
          status: RetestStatus.REQUESTED,
          requestNotes: sanitizedNotes,
        },
        include: {
          requestedBy: { select: { id: true, fullName: true } },
          verifiedBy: { select: { id: true, fullName: true } },
        },
      });

      await tx.finding.update({
        where: { id: findingId },
        data: { status: FindingStatus.RETEST_REQUESTED },
      });

      return created;
    });

    await this.audit.log({
      actorId: actor.sub,
      action: 'FINDING_RETEST_REQUESTED',
      entityType: 'FindingRetest',
      entityId: retest.id,
      metadata: { assessmentId, findingId, findingCode: finding.findingCode },
    });

    return retest;
  }

  /**
   * Retest Workflow Step 2 (Pentester / Lead / Admin ONLY):
   * Records verification outcome and transitions Finding lifecycle automatically.
   */
  async verifyRetest(
    assessmentId: string,
    findingId: string,
    retestId: string,
    dto: VerifyRetestDto,
    actor: AuthenticatedPrincipal,
  ) {
    const allowedOutcomes: RetestStatus[] = [
      RetestStatus.PASSED_FIXED,
      RetestStatus.FAILED_STILL_VULNERABLE,
      RetestStatus.PARTIALLY_FIXED,
    ];
    if (!allowedOutcomes.includes(dto.outcome)) {
      throw new BadRequestException(
        'Outcome must be PASSED_FIXED, FAILED_STILL_VULNERABLE, or PARTIALLY_FIXED',
      );
    }

    const existing = await this.prisma.findingRetest.findFirst({
      where: { id: retestId, findingId, finding: { assessmentId } },
      include: { finding: { select: { findingCode: true } } },
    });
    if (!existing) {
      throw new NotFoundException('Retest record not found in this assessment');
    }

    const sanitizedVerification = applyTrueRedaction(dto.verificationNotes, {
      autoRedactHeaders: true,
    }).text;

    const nextFindingStatus =
      dto.outcome === RetestStatus.PASSED_FIXED
        ? FindingStatus.RESOLVED
        : FindingStatus.IN_REMEDIATION;

    const verified = await this.prisma.$transaction(async (tx) => {
      const updatedRetest = await tx.findingRetest.update({
        where: { id: retestId },
        data: {
          status: dto.outcome,
          verifiedById: actor.sub,
          verificationNotes: sanitizedVerification,
          verifiedAt: new Date(),
        },
        include: {
          requestedBy: { select: { id: true, fullName: true } },
          verifiedBy: { select: { id: true, fullName: true } },
        },
      });

      await tx.finding.update({
        where: { id: findingId },
        data: { status: nextFindingStatus },
      });

      return updatedRetest;
    });

    await this.audit.log({
      actorId: actor.sub,
      action: 'FINDING_RETEST_VERIFIED',
      entityType: 'FindingRetest',
      entityId: retestId,
      metadata: {
        assessmentId,
        findingId,
        findingCode: existing.finding.findingCode,
        outcome: dto.outcome,
        newFindingStatus: nextFindingStatus,
      },
    });

    return {
      ...verified,
      newFindingStatus: nextFindingStatus,
    };
  }

  private computeServerCvss(vectorString: string) {
    try {
      return defaultCvssEngine.calculate(vectorString);
    } catch (err) {
      throw new BadRequestException(err instanceof Error ? err.message : 'Invalid CVSS vector');
    }
  }

  private prepareEvidenceData(ev: EvidenceInputDto, fallbackOrder: number) {
    let contentText = ev.contentText ?? null;
    let isRedacted = false;

    if (contentText !== null) {
      const redacted = applyTrueRedaction(contentText, {
        ranges: ev.redactionRanges,
        autoRedactHeaders: ev.autoRedactHeaders ?? false,
      });
      contentText = redacted.text;
      isRedacted = redacted.isRedacted;
    }

    return {
      type: ev.type,
      caption: ev.caption?.trim() ?? null,
      contentText,
      fileStorageKey: ev.fileStorageKey ?? null,
      exifStripped: ev.type === EvidenceType.SCREENSHOT,
      isRedacted,
      sortOrder: ev.sortOrder ?? fallbackOrder,
    };
  }

  private async generateNextFindingCode(assessmentId: string): Promise<string> {
    const existing = await this.prisma.finding.findMany({
      where: { assessmentId },
      select: { findingCode: true },
    });
    let maxNum = 0;
    for (const row of existing) {
      const match = /^VULN-(\d+)$/.exec(row.findingCode);
      if (match) {
        const n = Number(match[1]);
        if (n > maxNum) maxNum = n;
      }
    }
    return `VULN-${String(maxNum + 1).padStart(3, '0')}`;
  }

  private async assertAssetsBelongToAssessment(assessmentId: string, assetIds: string[]) {
    const uniqueIds = [...new Set(assetIds)];
    if (uniqueIds.length === 0) return;

    const count = await this.prisma.asset.count({
      where: { assessmentId, id: { in: uniqueIds } },
    });
    if (count !== uniqueIds.length) {
      throw new BadRequestException('One or more affected assets do not belong to this assessment');
    }
  }

  private computeFingerprint(
    assessmentId: string,
    title: string,
    cweId: string | undefined,
    endpoint: string,
  ): string {
    return crypto
      .createHash('sha256')
      .update(`${assessmentId}|${title.trim().toLowerCase()}|${cweId ?? ''}|${endpoint.trim().toLowerCase()}`)
      .digest('hex');
  }

  private defaultHorizonForSeverity(severity: Severity): RemediationHorizon {
    if (severity === Severity.CRITICAL || severity === Severity.HIGH) {
      return RemediationHorizon.IMMEDIATE_24_72H;
    }
    if (severity === Severity.MEDIUM) {
      return RemediationHorizon.SHORT_TERM;
    }
    return RemediationHorizon.LONG_TERM;
  }
}
