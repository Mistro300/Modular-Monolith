import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Param,
  Patch,
  Post,
  UploadedFile,
  UseGuards,
  UseInterceptors,
} from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import { ProjectRole, ScanSourceTool } from '@prisma/client';
import {
  AuthenticatedPrincipal,
  CurrentUser,
  RequireProjectRoles,
} from '../auth/decorators/auth.decorators';
import { AssessmentAccessGuard } from '../auth/guards/assessment-access.guard';
import {
  CommitScanImportDto,
  UpdateStagingTriageDto,
  UploadScanDto,
} from './dto/ingestion.dto';
import { IngestionService } from './ingestion.service';

@UseGuards(AssessmentAccessGuard)
@RequireProjectRoles(ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER)
@Controller('assessments/:assessmentId/imports')
export class IngestionController {
  constructor(private readonly ingestionService: IngestionService) {}

  @Get()
  listImports(@Param('assessmentId') assessmentId: string) {
    return this.ingestionService.listImports(assessmentId);
  }

  @Post('upload')
  @UseInterceptors(
    FileInterceptor('file', {
      limits: { fileSize: 10 * 1024 * 1024 },
    }),
  )
  uploadScan(
    @Param('assessmentId') assessmentId: string,
    @UploadedFile() file: Express.Multer.File | undefined,
    @Body() dto: UploadScanDto,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    if (!file) {
      throw new BadRequestException('Scan report file is required');
    }
    if (!Object.values(ScanSourceTool).includes(dto.sourceTool)) {
      throw new BadRequestException('Invalid sourceTool');
    }
    return this.ingestionService.uploadAndStageScan(
      assessmentId,
      dto.sourceTool,
      file,
      user,
    );
  }

  @Get(':importId/staging')
  getStaging(
    @Param('assessmentId') assessmentId: string,
    @Param('importId') importId: string,
  ) {
    return this.ingestionService.getStagingItems(assessmentId, importId);
  }

  @Patch(':importId/staging/:itemId')
  updateTriage(
    @Param('assessmentId') assessmentId: string,
    @Param('importId') importId: string,
    @Param('itemId') itemId: string,
    @Body() dto: UpdateStagingTriageDto,
  ) {
    return this.ingestionService.updateStagingTriage(
      assessmentId,
      importId,
      itemId,
      dto.triageStatus,
    );
  }

  @Post(':importId/commit')
  commitImport(
    @Param('assessmentId') assessmentId: string,
    @Param('importId') importId: string,
    @Body() dto: CommitScanImportDto,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    return this.ingestionService.commitStagedItems(
      assessmentId,
      importId,
      dto.selectedItemIds,
      user,
    );
  }
}
