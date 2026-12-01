import { Injectable, NotFoundException } from '@nestjs/common';
import {
  AssessmentMethodology,
  AssessmentStatus,
  AssetCriticality,
  ClassificationLevel,
  FindingStatus,
  GlobalRole,
  ProjectRole,
  Severity,
} from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AuthenticatedPrincipal } from '../auth/decorators/auth.decorators';
import { CreateAssessmentDto, CreateAssetDto } from './dto/assessments.dto';

@Injectable()
export class AssessmentsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  async listOrganizations() {
    return this.prisma.organization.findMany({
      orderBy: { name: 'asc' },
    });
  }

  async listAssessmentsForUser(user: AuthenticatedPrincipal) {
    const where =
      user.role === GlobalRole.ADMIN
        ? {}
        : user.role === GlobalRole.CLIENT
          ? {
              organizationId: user.organizationId ?? '__none__',
              members: {
                some: { userId: user.sub, projectRole: ProjectRole.CLIENT_VIEWER },
              },
            }
          : {
              members: { some: { userId: user.sub } },
            };

    const assessments = await this.prisma.assessment.findMany({
      where,
      include: {
        organization: { select: { id: true, name: true, industry: true } },
        members: {
          include: {
            user: { select: { id: true, fullName: true, email: true, role: true } },
          },
        },
        findings: {
          select: { severity: true, status: true, finalScore: true },
        },
        _count: {
          select: { assets: true, findings: true, reportSnapshots: true },
        },
      },
      orderBy: { updatedAt: 'desc' },
    });

    return assessments.map((a) => {
      const severityCounts: Record<Severity, number> = {
        CRITICAL: 0,
        HIGH: 0,
        MEDIUM: 0,
        LOW: 0,
        INFO: 0,
      };
      let resolvedCount = 0;
      let maxScore = 0;

      for (const f of a.findings) {
        severityCounts[f.severity]++;
        if (f.status === FindingStatus.RESOLVED || f.status === FindingStatus.ACCEPTED_RISK) {
          resolvedCount++;
        }
        const num = Number(f.finalScore);
        if (num > maxScore) maxScore = num;
      }

      const total = a.findings.length;
      const remediationRate = total === 0 ? 100 : Math.round((resolvedCount / total) * 100);
      const { findings: _omit, ...rest } = a;
      return {
        ...rest,
        severityCounts,
        maxCvssScore: maxScore,
        remediationRate,
      };
    });
  }

  async getAssessmentDetail(assessmentId: string) {
    const assessment = await this.prisma.assessment.findUnique({
      where: { id: assessmentId },
      include: {
        organization: true,
        members: {
          include: {
            user: { select: { id: true, fullName: true, email: true, role: true } },
          },
          orderBy: { assignedAt: 'asc' },
        },
        assets: { orderBy: { createdAt: 'asc' } },
        findings: {
          select: {
            id: true,
            findingCode: true,
            title: true,
            owaspCategory: true,
            severity: true,
            status: true,
            finalScore: true,
            remediationHorizon: true,
            updatedAt: true,
          },
          orderBy: [{ finalScore: 'desc' }, { findingCode: 'asc' }],
        },
      },
    });

    if (!assessment) {
      throw new NotFoundException('Assessment not found');
    }
    return assessment;
  }

  async createAssessment(dto: CreateAssessmentDto, actor: AuthenticatedPrincipal) {
    const org = await this.prisma.organization.findUnique({ where: { id: dto.organizationId } });
    if (!org) {
      throw new NotFoundException('Target organization not found');
    }

    const created = await this.prisma.assessment.create({
      data: {
        organizationId: dto.organizationId,
        title: dto.title.trim(),
        scopeSummary: dto.scopeSummary.trim(),
        methodology: dto.methodology ?? AssessmentMethodology.OWASP_TOP_10_2021,
        classification: dto.classification ?? ClassificationLevel.CONFIDENTIAL,
        startDate: new Date(dto.startDate),
        endDate: dto.endDate ? new Date(dto.endDate) : null,
        status: dto.status ?? AssessmentStatus.IN_PROGRESS,
        executiveSummary: dto.executiveSummary?.trim() ?? null,
        members: {
          create: {
            userId: actor.sub,
            projectRole: ProjectRole.LEAD_PENTESTER,
          },
        },
      },
      include: {
        organization: { select: { id: true, name: true } },
      },
    });

    await this.audit.log({
      actorId: actor.sub,
      action: 'ASSESSMENT_CREATED',
      entityType: 'Assessment',
      entityId: created.id,
      metadata: { title: created.title, organizationId: created.organizationId },
    });

    return created;
  }

  async listAssets(assessmentId: string) {
    return this.prisma.asset.findMany({
      where: { assessmentId },
      include: { _count: { select: { findings: true } } },
      orderBy: [{ criticality: 'desc' }, { identifier: 'asc' }],
    });
  }

  async createAsset(assessmentId: string, dto: CreateAssetDto, actor: AuthenticatedPrincipal) {
    const asset = await this.prisma.asset.create({
      data: {
        assessmentId,
        identifier: dto.identifier.trim(),
        assetType: dto.assetType,
        port: dto.port ?? null,
        service: dto.service?.trim() ?? null,
        criticality: dto.criticality ?? AssetCriticality.MEDIUM,
        notes: dto.notes?.trim() ?? null,
      },
    });

    await this.audit.log({
      actorId: actor.sub,
      action: 'ASSET_CREATED',
      entityType: 'Asset',
      entityId: asset.id,
      metadata: { assessmentId, identifier: asset.identifier, assetType: asset.assetType },
    });

    return asset;
  }
}
