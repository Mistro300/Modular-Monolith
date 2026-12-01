import { ClassificationLevel, ReportType } from '@prisma/client';
import {
  IsBoolean,
  IsDateString,
  IsEnum,
  IsOptional,
  IsString,
  MinLength,
} from 'class-validator';

export class PublishSnapshotDto {
  @IsString()
  @MinLength(2)
  versionLabel!: string;

  @IsOptional()
  @IsEnum(ReportType)
  reportType?: ReportType;

  @IsOptional()
  @IsEnum(ClassificationLevel)
  classification?: ClassificationLevel;

  @IsOptional()
  @IsBoolean()
  enableShareLink?: boolean;

  @IsOptional()
  @IsString()
  @MinLength(4)
  passcode?: string;

  @IsOptional()
  @IsDateString()
  expiresAt?: string;
}

export class ExportPdfOptionsDto {
  @IsOptional()
  @IsEnum(ReportType)
  reportType?: ReportType;

  @IsOptional()
  @IsBoolean()
  includeInfo?: boolean;

  @IsOptional()
  @IsBoolean()
  includeRawPoc?: boolean;
}

export class UnlockSharedReportDto {
  @IsOptional()
  @IsString()
  passcode?: string;
}
