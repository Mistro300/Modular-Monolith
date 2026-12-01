import { ScanSourceTool, StagingTriageStatus } from '@prisma/client';
import { IsArray, IsEnum, IsOptional, IsString } from 'class-validator';

export class UploadScanDto {
  @IsEnum(ScanSourceTool)
  sourceTool!: ScanSourceTool;
}

export class UpdateStagingTriageDto {
  @IsEnum(StagingTriageStatus)
  triageStatus!: StagingTriageStatus;
}

export class CommitScanImportDto {
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  selectedItemIds?: string[];
}
