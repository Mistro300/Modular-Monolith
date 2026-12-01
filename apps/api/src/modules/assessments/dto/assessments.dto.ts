import {
  AssessmentMethodology,
  AssessmentStatus,
  AssetCriticality,
  AssetType,
  ClassificationLevel,
} from '@prisma/client';
import {
  IsDateString,
  IsEnum,
  IsInt,
  IsOptional,
  IsString,
  Max,
  Min,
  MinLength,
} from 'class-validator';

export class CreateAssessmentDto {
  @IsString()
  organizationId!: string;

  @IsString()
  @MinLength(3)
  title!: string;

  @IsString()
  @MinLength(5)
  scopeSummary!: string;

  @IsOptional()
  @IsEnum(AssessmentMethodology)
  methodology?: AssessmentMethodology;

  @IsOptional()
  @IsEnum(ClassificationLevel)
  classification?: ClassificationLevel;

  @IsDateString()
  startDate!: string;

  @IsOptional()
  @IsDateString()
  endDate?: string;

  @IsOptional()
  @IsEnum(AssessmentStatus)
  status?: AssessmentStatus;

  @IsOptional()
  @IsString()
  executiveSummary?: string;
}

export class CreateAssetDto {
  @IsString()
  @MinLength(2)
  identifier!: string;

  @IsEnum(AssetType)
  assetType!: AssetType;

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(65535)
  port?: number;

  @IsOptional()
  @IsString()
  service?: string;

  @IsOptional()
  @IsEnum(AssetCriticality)
  criticality?: AssetCriticality;

  @IsOptional()
  @IsString()
  notes?: string;
}
