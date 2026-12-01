import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  Get,
  Param,
  Patch,
  Post,
  Query,
  UploadedFile,
  UseGuards,
  UseInterceptors,
} from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import { FindingStatus, ProjectRole, Severity } from '@prisma/client';
import {
  AuthenticatedPrincipal,
  CurrentUser,
  RequireProjectRoles,
} from '../auth/decorators/auth.decorators';
import { AssessmentAccessGuard } from '../auth/guards/assessment-access.guard';
import {
  CreateFindingDto,
  ReorderEvidencesDto,
  RequestRetestDto,
  UpdateFindingDto,
  VerifyRetestDto,
} from './dto/findings.dto';
import { FindingsService } from './findings.service';

@UseGuards(AssessmentAccessGuard)
@Controller('assessments/:assessmentId/findings')
export class FindingsController {
  constructor(private readonly findingsService: FindingsService) {}

  @Get()
  list(
    @Param('assessmentId') assessmentId: string,
    @Query('severity') severity?: Severity,
    @Query('status') status?: FindingStatus,
    @Query('owaspCategory') owaspCategory?: string,
    @Query('search') search?: string,
  ) {
    return this.findingsService.listFindings(assessmentId, {
      severity,
      status,
      owaspCategory,
      search,
    });
  }

  @Get(':findingId')
  getOne(
    @Param('assessmentId') assessmentId: string,
    @Param('findingId') findingId: string,
  ) {
    return this.findingsService.getFindingDetail(assessmentId, findingId);
  }

  @RequireProjectRoles(ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER)
  @Post()
  create(
    @Param('assessmentId') assessmentId: string,
    @Body() dto: CreateFindingDto,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    return this.findingsService.createFinding(assessmentId, dto, user);
  }

  @RequireProjectRoles(ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER)
  @Patch(':findingId')
  update(
    @Param('assessmentId') assessmentId: string,
    @Param('findingId') findingId: string,
    @Body() dto: UpdateFindingDto,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    return this.findingsService.updateFinding(assessmentId, findingId, dto, user);
  }

  @RequireProjectRoles(ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER)
  @Post(':findingId/evidences/screenshot')
  @UseInterceptors(
    FileInterceptor('file', {
      limits: { fileSize: 5 * 1024 * 1024 },
    }),
  )
  uploadScreenshot(
    @Param('assessmentId') assessmentId: string,
    @Param('findingId') findingId: string,
    @UploadedFile() file: Express.Multer.File | undefined,
    @Body('caption') caption: string | undefined,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    if (!file) {
      throw new BadRequestException('Screenshot file is required');
    }
    return this.findingsService.uploadScreenshotEvidence(
      assessmentId,
      findingId,
      file,
      caption,
      user,
    );
  }

  @RequireProjectRoles(ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER)
  @Patch(':findingId/evidences/reorder')
  reorderEvidences(
    @Param('assessmentId') assessmentId: string,
    @Param('findingId') findingId: string,
    @Body() dto: ReorderEvidencesDto,
  ) {
    return this.findingsService.reorderEvidences(assessmentId, findingId, dto.orderedIds);
  }

  @RequireProjectRoles(ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER)
  @Delete(':findingId/evidences/:evidenceId')
  deleteEvidence(
    @Param('assessmentId') assessmentId: string,
    @Param('findingId') findingId: string,
    @Param('evidenceId') evidenceId: string,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    return this.findingsService.deleteEvidence(assessmentId, findingId, evidenceId, user);
  }

  /**
   * Both Client Viewer (own org) and Pentesters may request a retest after deploying a fix.
   */
  @RequireProjectRoles(
    ProjectRole.CLIENT_VIEWER,
    ProjectRole.PENTESTER,
    ProjectRole.LEAD_PENTESTER,
  )
  @Post(':findingId/retests')
  requestRetest(
    @Param('assessmentId') assessmentId: string,
    @Param('findingId') findingId: string,
    @Body() dto: RequestRetestDto,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    return this.findingsService.requestRetest(assessmentId, findingId, dto, user);
  }

  /**
   * Strictly Pentester / Lead Pentester / Admin ONLY — Clients can NEVER self-verify fixes.
   */
  @RequireProjectRoles(ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER)
  @Patch(':findingId/retests/:retestId/verify')
  verifyRetest(
    @Param('assessmentId') assessmentId: string,
    @Param('findingId') findingId: string,
    @Param('retestId') retestId: string,
    @Body() dto: VerifyRetestDto,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    return this.findingsService.verifyRetest(assessmentId, findingId, retestId, dto, user);
  }
}
