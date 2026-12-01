import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Patch,
  Post,
  Query,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { FindingStatus, ProjectRole } from '@prisma/client';
import { Request, Response } from 'express';
import {
  AuthenticatedPrincipal,
  CurrentUser,
  Public,
  RequireProjectRoles,
} from '../auth/decorators/auth.decorators';
import { AssessmentAccessGuard } from '../auth/guards/assessment-access.guard';
import {
  ExportPdfOptionsDto,
  PublishSnapshotDto,
  UnlockSharedReportDto,
} from './dto/reporting.dto';
import { ReportingService } from './reporting.service';

@UseGuards(AssessmentAccessGuard)
@Controller('assessments/:assessmentId')
export class ReportingController {
  constructor(private readonly reportingService: ReportingService) {}

  @Get('dashboard')
  getDashboard(
    @Param('assessmentId') assessmentId: string,
    @Query('status') status?: FindingStatus,
    @Query('assetId') assetId?: string,
  ) {
    return this.reportingService.getDashboardAnalytics(assessmentId, { status, assetId });
  }

  @Get('reports/live')
  getLiveReport(@Param('assessmentId') assessmentId: string) {
    return this.reportingService.buildLiveReportPayload(assessmentId, false);
  }

  @Get('reports/snapshots')
  listSnapshots(@Param('assessmentId') assessmentId: string) {
    return this.reportingService.listSnapshots(assessmentId);
  }

  @RequireProjectRoles(ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER)
  @Post('reports/snapshots')
  publishSnapshot(
    @Param('assessmentId') assessmentId: string,
    @Body() dto: PublishSnapshotDto,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    return this.reportingService.publishSnapshot(assessmentId, dto, user);
  }

  @RequireProjectRoles(ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER)
  @Patch('reports/snapshots/:snapshotId/revoke')
  revokeSnapshot(
    @Param('assessmentId') assessmentId: string,
    @Param('snapshotId') snapshotId: string,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    return this.reportingService.revokeSnapshotShare(assessmentId, snapshotId, user);
  }

  @Post('reports/export-pdf')
  async exportLivePdf(
    @Param('assessmentId') assessmentId: string,
    @Body() dto: ExportPdfOptionsDto,
    @CurrentUser() user: AuthenticatedPrincipal,
    @Res() res: Response,
  ) {
    const { buffer, filename } = await this.reportingService.exportPdfReport(
      assessmentId,
      dto,
      user,
    );
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(buffer);
  }

  @Post('reports/snapshots/:snapshotId/export-pdf')
  async exportSnapshotPdf(
    @Param('assessmentId') assessmentId: string,
    @Param('snapshotId') snapshotId: string,
    @Body() dto: ExportPdfOptionsDto,
    @CurrentUser() user: AuthenticatedPrincipal,
    @Res() res: Response,
  ) {
    const { buffer, filename } = await this.reportingService.exportPdfReport(
      assessmentId,
      dto,
      user,
      snapshotId,
    );
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(buffer);
  }
}

@Controller('shared-reports')
export class SharedReportController {
  constructor(private readonly reportingService: ReportingService) {}

  @Public()
  @Get(':token/meta')
  @Throttle({ default: { limit: 20, ttl: 60_000 } })
  getMeta(@Param('token') token: string) {
    return this.reportingService.getSharedReportMeta(token);
  }

  @Public()
  @Post(':token/unlock')
  @HttpCode(HttpStatus.OK)
  @Throttle({ default: { limit: 5, ttl: 60_000 } })
  unlock(
    @Param('token') token: string,
    @Body() dto: UnlockSharedReportDto,
    @Req() req: Request,
  ) {
    return this.reportingService.unlockSharedReport(token, dto.passcode, {
      ipAddress: req.ip,
      userAgent: req.headers['user-agent'],
    });
  }
}
