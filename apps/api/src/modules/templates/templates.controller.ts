import {
  BadRequestException,
  Body,
  Controller,
  Get,
  NotFoundException,
  Param,
  Post,
  Query,
} from '@nestjs/common';
import { GlobalRole, Prisma, RemediationHorizon } from '@prisma/client';
import { defaultCvssEngine } from '@vulnops/cvss-engine';
import { IsArray, IsEnum, IsOptional, IsString, MinLength } from 'class-validator';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AuthenticatedPrincipal, CurrentUser, Roles } from '../auth/decorators/auth.decorators';

export class CreateTemplateDto {
  @IsString()
  @MinLength(3)
  slug!: string;

  @IsString()
  @MinLength(3)
  title!: string;

  @IsOptional()
  @IsString()
  titleAr?: string;

  @IsString()
  owaspCategory!: string;

  @IsOptional()
  @IsString()
  owaspVersion?: string;

  @IsString()
  cweId!: string;

  @IsString()
  defaultCvssVector!: string;

  @IsOptional()
  @IsEnum(RemediationHorizon)
  remediationHorizon?: RemediationHorizon;

  @IsString()
  descriptionTpl!: string;

  @IsString()
  businessImpactTpl!: string;

  @IsString()
  remediationTpl!: string;

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  references?: string[];
}

@Controller('templates')
export class TemplatesController {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
  ) {}

  @Roles(GlobalRole.ADMIN, GlobalRole.LEAD, GlobalRole.PENTESTER)
  @Get()
  async list(
    @Query('owaspCategory') owaspCategory?: string,
    @Query('search') search?: string,
  ) {
    return this.prisma.vulnerabilityTemplate.findMany({
      where: {
        ...(owaspCategory ? { owaspCategory } : {}),
        ...(search
          ? {
              OR: [
                { title: { contains: search, mode: 'insensitive' } },
                { titleAr: { contains: search, mode: 'insensitive' } },
                { cweId: { contains: search, mode: 'insensitive' } },
                { owaspCategory: { contains: search, mode: 'insensitive' } },
              ],
            }
          : {}),
      },
      orderBy: [{ owaspCategory: 'asc' }, { title: 'asc' }],
    });
  }

  @Roles(GlobalRole.ADMIN, GlobalRole.LEAD, GlobalRole.PENTESTER)
  @Get(':id')
  async findOne(@Param('id') id: string) {
    const tpl = await this.prisma.vulnerabilityTemplate.findUnique({ where: { id } });
    if (!tpl) {
      throw new NotFoundException('Vulnerability template not found');
    }
    return tpl;
  }

  @Roles(GlobalRole.ADMIN, GlobalRole.LEAD)
  @Post()
  async create(@Body() dto: CreateTemplateDto, @CurrentUser() user: AuthenticatedPrincipal) {
    let cvssResult;
    try {
      cvssResult = defaultCvssEngine.calculate(dto.defaultCvssVector);
    } catch (err) {
      throw new BadRequestException(err instanceof Error ? err.message : 'Invalid CVSS vector');
    }

    const created = await this.prisma.vulnerabilityTemplate.create({
      data: {
        slug: dto.slug.trim().toLowerCase(),
        title: dto.title.trim(),
        titleAr: dto.titleAr?.trim() ?? null,
        owaspCategory: dto.owaspCategory,
        owaspVersion: dto.owaspVersion ?? '2021',
        cweId: dto.cweId,
        defaultCvssVector: cvssResult.vectorString,
        defaultSeverity: cvssResult.severity,
        remediationHorizon: dto.remediationHorizon ?? RemediationHorizon.SHORT_TERM,
        descriptionTpl: dto.descriptionTpl,
        businessImpactTpl: dto.businessImpactTpl,
        remediationTpl: dto.remediationTpl,
        referencesJson: (dto.references ?? []) as Prisma.InputJsonValue,
      },
    });

    await this.audit.log({
      actorId: user.sub,
      action: 'TEMPLATE_CREATED',
      entityType: 'VulnerabilityTemplate',
      entityId: created.id,
      metadata: { slug: created.slug, owaspCategory: created.owaspCategory },
    });

    return created;
  }
}
