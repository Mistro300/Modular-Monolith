import {
  EvidenceType,
  FindingStatus,
  RemediationHorizon,
  RetestStatus,
} from '@prisma/client';
import { Type } from 'class-transformer';
import {
  IsArray,
  IsBoolean,
  IsEnum,
  IsInt,
  IsOptional,
  IsString,
  Min,
  MinLength,
  ValidateNested,
} from 'class-validator';

export class AffectedAssetInputDto {
  @IsString()
  assetId!: string;

  @IsOptional()
  @IsString()
  affectedEndpoint?: string;

  @IsOptional()
  @IsString()
  parameterName?: string;
}

export class RedactionRangeDto {
  @IsInt()
  @Min(0)
  start!: number;

  @IsInt()
  @Min(1)
  end!: number;
}

export class EvidenceInputDto {
  @IsOptional()
  @IsString()
  id?: string;

  @IsEnum(EvidenceType)
  type!: EvidenceType;

  @IsOptional()
  @IsString()
  caption?: string;

  @IsOptional()
  @IsString()
  contentText?: string;

  @IsOptional()
  @IsString()
  fileStorageKey?: string;

  @IsOptional()
  @IsBoolean()
  autoRedactHeaders?: boolean;

  @IsOptional()
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => RedactionRangeDto)
  redactionRanges?: RedactionRangeDto[];

  @IsOptional()
  @IsInt()
  @Min(0)
  sortOrder?: number;
}

export class CreateFindingDto {
  @IsString()
  @MinLength(3)
  title!: string;

  @IsOptional()
  @IsString()
  templateId?: string;

  @IsString()
  owaspCategory!: string;

  @IsOptional()
  @IsString()
  owaspVersion?: string;

  @IsOptional()
  @IsString()
  cweId?: string;

  @IsString()
  cvssVector!: string;

  @IsOptional()
  @IsEnum(FindingStatus)
  status?: FindingStatus;

  @IsOptional()
  @IsEnum(RemediationHorizon)
  remediationHorizon?: RemediationHorizon;

  @IsString()
  description!: string;

  @IsString()
  businessImpact!: string;

  @IsString()
  remediation!: string;

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  references?: string[];

  @IsOptional()
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => AffectedAssetInputDto)
  affectedAssets?: AffectedAssetInputDto[];

  @IsOptional()
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => EvidenceInputDto)
  evidences?: EvidenceInputDto[];
}

export class UpdateFindingDto {
  @IsOptional()
  @IsString()
  @MinLength(3)
  title?: string;

  @IsOptional()
  @IsString()
  owaspCategory?: string;

  @IsOptional()
  @IsString()
  owaspVersion?: string;

  @IsOptional()
  @IsString()
  cweId?: string;

  @IsOptional()
  @IsString()
  cvssVector?: string;

  @IsOptional()
  @IsEnum(FindingStatus)
  status?: FindingStatus;

  @IsOptional()
  @IsEnum(RemediationHorizon)
  remediationHorizon?: RemediationHorizon;

  @IsOptional()
  @IsString()
  description?: string;

  @IsOptional()
  @IsString()
  businessImpact?: string;

  @IsOptional()
  @IsString()
  remediation?: string;

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  references?: string[];

  @IsOptional()
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => AffectedAssetInputDto)
  affectedAssets?: AffectedAssetInputDto[];

  @IsOptional()
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => EvidenceInputDto)
  evidences?: EvidenceInputDto[];
}

export class ReorderEvidencesDto {
  @IsArray()
  @IsString({ each: true })
  orderedIds!: string[];
}

export class RequestRetestDto {
  @IsString()
  @MinLength(5)
  requestNotes!: string;
}

export class VerifyRetestDto {
  @IsEnum(RetestStatus)
  outcome!: RetestStatus;

  @IsString()
  @MinLength(5)
  verificationNotes!: string;
}
