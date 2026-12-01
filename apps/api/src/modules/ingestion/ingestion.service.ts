import crypto from 'node:crypto';
import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
} from '@nestjs/common';
import {
  AssetCriticality,
  AssetType,
  EvidenceType,
  FindingStatus,
  Prisma,
  ScanImportStatus,
  ScanSourceTool,
  Severity,
  StagingTriageStatus,
} from '@prisma/client';
import {
  defaultScanParserEngine,
  XmlSecurityError,
} from '@vulnops/scan-parsers';
import { ScanSourceTool as SharedScanSourceTool } from '@vulnops/shared-types';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AuthenticatedPrincipal } from '../auth/decorators/auth.decorators';
import { FindingsService } from '../findings/findings.service';
import { applyTrueRedaction } from '../findings/security/redaction.util';

@Injectable()
export class IngestionService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly findingsService: FindingsService,
  ) {}

  async listImports(assessmentId: string) {
    return this.prisma.scanImport.findMany({
      where: { assessmentId },
      include: {
        uploadedBy: { select: { id: true, fullName: true } },
        _count: { select: { stagingItems: true, findings: true } },
      },
      orderBy: { createdAt: 'desc' },
    });
  }

  async getStagingItems(assessmentId: string, importId: string) {
    const scanImport = await this.prisma.scanImport.findFirst({
      where: { id: importId, assessmentId },
      include: {
        uploadedBy: { select: { id: true, fullName: true } },
        stagingItems: {
          include: {
            matchedFinding: {
              select: { id: true, findingCode: true, title: true, severity: true },
            },
          },
          orderBy: [{ triageStatus: 'asc' }, { estimatedSeverity: 'desc' }],
        },
      },
    });

    if (!scanImport) {
      throw new NotFoundException('Scan import record not found in this assessment');
    }
    return scanImport;
  }

  async uploadAndStageScan(
    assessmentId: string,
    sourceTool: ScanSourceTool,
    file: Express.Multer.File,
    actor: AuthenticatedPrincipal,
  ) {
    if (!file || !file.buffer || file.buffer.length === 0) {
      throw new BadRequestException('Uploaded scan file is empty');
    }

    const fileHash = crypto.createHash('sha256').update(file.buffer).digest('hex');

    // Prevent exact duplicate scan file ingestion
    const duplicateFile = await this.prisma.scanImport.findUnique({
      where: { assessmentId_fileHash: { assessmentId, fileHash } },
    });
    if (duplicateFile) {
      throw new ConflictException(
        `This exact scan file was already uploaded (import ID: ${duplicateFile.id}). Open it in Staging to review.`,
      );
    }

    const rawText = file.buffer.toString('utf8');
    let parsed;
    try {
      parsed = defaultScanParserEngine.parse(
        sourceTool as unknown as SharedScanSourceTool,
        rawText,
      );
    } catch (err) {
      if (err instanceof XmlSecurityError) {
        await this.audit.log({
          actorId: actor.sub,
          action: 'SCAN_IMPORT_SECURITY_BLOCKED',
          entityType: 'Assessment',
          entityId: assessmentId,
          metadata: {
            sourceTool,
            filename: file.originalname,
            reason: err.message,
          },
        });
      }
      throw new BadRequestException(
        err instanceof Error ? err.message : 'Failed to parse scan report file',
      );
    }

    // Upsert discovered assets cleanly
    const existingAssets = await this.prisma.asset.findMany({
      where: { assessmentId },
    });
    const assetKeySet = new Set(
      existingAssets.map((a) => `${a.identifier.toLowerCase()}|${a.port ?? ''}`),
    );

    let newAssetsCount = 0;
    for (const a of parsed.assets) {
      const key = `${a.identifier.toLowerCase()}|${a.port ?? ''}`;
      if (!assetKeySet.has(key)) {
        await this.prisma.asset.create({
          data: {
            assessmentId,
            identifier: a.identifier,
            assetType: a.assetType as AssetType,
            port: a.port ?? null,
            service: a.service ?? null,
            criticality: AssetCriticality.MEDIUM,
          },
        });
        assetKeySet.add(key);
        newAssetsCount++;
      }
    }

    // Load existing findings for deduplication matching
    const existingFindings = await this.prisma.finding.findMany({
      where: { assessmentId },
      select: {
        id: true,
        fingerprintHash: true,
        cweId: true,
        title: true,
        assets: { select: { affectedEndpoint: true } },
      },
    });

    const findingByFingerprint = new Map<string, string>();
    for (const f of existingFindings) {
      findingByFingerprint.set(f.fingerprintHash, f.id);
    }

    const seenInThisImport = new Set<string>();
    const stagingRows: Prisma.ScanImportStagingItemCreateWithoutScanImportInput[] = [];

    for (const item of parsed.findings) {
      // Match either exact fingerprintHash OR same CWE + overlapping endpoint/title heuristic
      let matchedFindingId = findingByFingerprint.get(item.fingerprintHash) ?? null;

      if (!matchedFindingId && item.cweId) {
        const heuristicMatch = existingFindings.find(
          (ef) =>
            ef.cweId === item.cweId &&
            ef.assets.some(
              (a) =>
                a.affectedEndpoint &&
                item.affectedEndpoint.toLowerCase().includes(a.affectedEndpoint.toLowerCase()),
            ),
        );
        if (heuristicMatch) {
          matchedFindingId = heuristicMatch.id;
        }
      }

      const isDupInBatch = seenInThisImport.has(item.fingerprintHash);
      seenInThisImport.add(item.fingerprintHash);

      const triageStatus =
        matchedFindingId || isDupInBatch
          ? StagingTriageStatus.DUPLICATE
          : StagingTriageStatus.NEW;

      // Defense-in-depth: scrub sensitive Authorization/Cookie headers before even staging
      const redactedReq = item.evidenceHttpRequest
        ? applyTrueRedaction(item.evidenceHttpRequest, { autoRedactHeaders: true }).text
        : undefined;
      const redactedResp = item.evidenceHttpResponse
        ? applyTrueRedaction(item.evidenceHttpResponse, { autoRedactHeaders: true }).text
        : undefined;

      stagingRows.push({
        assessment: { connect: { id: assessmentId } },
        title: item.title,
        owaspCategory: item.owaspCategory,
        cweId: item.cweId,
        cvssVector: item.cvssVector,
        estimatedSeverity: item.estimatedSeverity as Severity,
        affectedAssetRef: item.affectedAssetRef,
        affectedEndpoint: item.affectedEndpoint,
        description: item.description,
        remediation: item.remediation,
        rawPayloadJson: {
          ...item.rawPayloadJson,
          ...(redactedReq ? { evidenceHttpRequest: redactedReq } : {}),
          ...(redactedResp ? { evidenceHttpResponse: redactedResp } : {}),
        } as Prisma.InputJsonValue,
        fingerprintHash: item.fingerprintHash,
        triageStatus,
        ...(matchedFindingId ? { matchedFinding: { connect: { id: matchedFindingId } } } : {}),
      });
    }

    const scanImport = await this.prisma.scanImport.create({
      data: {
        assessmentId,
        sourceTool,
        originalFilename: file.originalname,
        fileHash,
        status: ScanImportStatus.STAGED,
        parsedCount: stagingRows.length,
        uploadedById: actor.sub,
        stagingItems: {
          create: stagingRows,
        },
      },
      include: {
        stagingItems: {
          include: {
            matchedFinding: {
              select: { id: true, findingCode: true, title: true, severity: true },
            },
          },
          orderBy: [{ triageStatus: 'asc' }, { estimatedSeverity: 'desc' }],
        },
      },
    });

    await this.audit.log({
      actorId: actor.sub,
      action: 'SCAN_IMPORT_STAGED',
      entityType: 'ScanImport',
      entityId: scanImport.id,
      metadata: {
        assessmentId,
        sourceTool,
        filename: file.originalname,
        parsedCount: stagingRows.length,
        discoveredAssetsCount: newAssetsCount,
      },
    });

    return {
      ...scanImport,
      discoveredAssetsCount: newAssetsCount,
    };
  }

  async updateStagingTriage(
    assessmentId: string,
    importId: string,
    itemId: string,
    triageStatus: StagingTriageStatus,
  ) {
    if (triageStatus === StagingTriageStatus.IMPORTED) {
      throw new BadRequestException('Use the commit endpoint to promote items to findings');
    }

    const item = await this.prisma.scanImportStagingItem.findFirst({
      where: { id: itemId, scanImportId: importId, assessmentId },
    });
    if (!item) {
      throw new NotFoundException('Staging item not found');
    }
    if (item.triageStatus === StagingTriageStatus.IMPORTED) {
      throw new BadRequestException('Item has already been imported into findings');
    }

    return this.prisma.scanImportStagingItem.update({
      where: { id: itemId },
      data: { triageStatus },
    });
  }

  async commitStagedItems(
    assessmentId: string,
    importId: string,
    selectedItemIds: string[] | undefined,
    actor: AuthenticatedPrincipal,
  ) {
    const scanImport = await this.prisma.scanImport.findFirst({
      where: { id: importId, assessmentId },
      include: { stagingItems: true },
    });
    if (!scanImport) {
      throw new NotFoundException('Scan import not found');
    }

    const candidates = scanImport.stagingItems.filter((item) => {
      if (item.triageStatus === StagingTriageStatus.IMPORTED) return false;
      if (selectedItemIds && selectedItemIds.length > 0) {
        return selectedItemIds.includes(item.id);
      }
      return item.triageStatus === StagingTriageStatus.NEW;
    });

    if (candidates.length === 0) {
      throw new BadRequestException('No eligible staging items selected for import');
    }

    const assets = await this.prisma.asset.findMany({ where: { assessmentId } });
    const createdFindings = [];

    for (const item of candidates) {
      const matchedAsset = assets.find(
        (a) =>
          item.affectedAssetRef &&
          a.identifier.toLowerCase() === item.affectedAssetRef.toLowerCase(),
      );

      const rawPayload = (item.rawPayloadJson ?? {}) as Record<string, unknown>;
      const evidences = [];
      if (typeof rawPayload.evidenceHttpRequest === 'string') {
        evidences.push({
          type: EvidenceType.HTTP_REQUEST,
          caption: `${scanImport.sourceTool} Captured HTTP Request`,
          contentText: rawPayload.evidenceHttpRequest,
          autoRedactHeaders: true,
          sortOrder: 0,
        });
      }
      if (typeof rawPayload.evidenceHttpResponse === 'string') {
        evidences.push({
          type: EvidenceType.HTTP_RESPONSE,
          caption: `${scanImport.sourceTool} Captured HTTP Response`,
          contentText: rawPayload.evidenceHttpResponse,
          autoRedactHeaders: true,
          sortOrder: 1,
        });
      }

      const finding = await this.findingsService.createFinding(
        assessmentId,
        {
          title: item.title,
          owaspCategory: item.owaspCategory ?? 'A05:2021',
          cweId: item.cweId ?? undefined,
          cvssVector:
            item.cvssVector ?? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N',
          status: FindingStatus.DRAFT,
          description: item.description ?? `Imported from ${scanImport.sourceTool}.`,
          businessImpact: `Automated finding detected by ${scanImport.sourceTool} on ${item.affectedEndpoint ?? 'target asset'}. Requires pentester impact confirmation.`,
          remediation: item.remediation ?? 'Review and apply OWASP hardening guidelines.',
          affectedAssets: matchedAsset
            ? [{ assetId: matchedAsset.id, affectedEndpoint: item.affectedEndpoint ?? undefined }]
            : [],
          evidences,
        },
        actor,
      );

      await this.prisma.finding.update({
        where: { id: finding.id },
        data: { scanImportId: scanImport.id },
      });

      await this.prisma.scanImportStagingItem.update({
        where: { id: item.id },
        data: {
          triageStatus: StagingTriageStatus.IMPORTED,
          matchedFindingId: finding.id,
        },
      });

      createdFindings.push(finding);
    }

    await this.prisma.scanImport.update({
      where: { id: scanImport.id },
      data: {
        status: ScanImportStatus.COMPLETED,
        completedAt: new Date(),
      },
    });

    await this.audit.log({
      actorId: actor.sub,
      action: 'SCAN_IMPORT_COMMITTED',
      entityType: 'ScanImport',
      entityId: scanImport.id,
      metadata: {
        assessmentId,
        sourceTool: scanImport.sourceTool,
        committedCount: createdFindings.length,
        findingCodes: createdFindings.map((f) => f.findingCode),
      },
    });

    return {
      importId: scanImport.id,
      committedCount: createdFindings.length,
      findings: createdFindings,
    };
  }
}
