import { Body, Controller, Get, Param, Post, UseGuards } from '@nestjs/common';
import { GlobalRole, ProjectRole } from '@prisma/client';
import {
  AuthenticatedPrincipal,
  CurrentUser,
  RequireProjectRoles,
  Roles,
} from '../auth/decorators/auth.decorators';
import { AssessmentAccessGuard } from '../auth/guards/assessment-access.guard';
import { AssessmentsService } from './assessments.service';
import { CreateAssessmentDto, CreateAssetDto } from './dto/assessments.dto';

@Controller('assessments')
export class AssessmentsController {
  constructor(private readonly assessmentsService: AssessmentsService) {}

  @Roles(GlobalRole.ADMIN, GlobalRole.LEAD, GlobalRole.PENTESTER)
  @Get('organizations')
  listOrganizations() {
    return this.assessmentsService.listOrganizations();
  }

  @Get()
  list(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.assessmentsService.listAssessmentsForUser(user);
  }

  @Roles(GlobalRole.ADMIN, GlobalRole.LEAD)
  @Post()
  create(@Body() dto: CreateAssessmentDto, @CurrentUser() user: AuthenticatedPrincipal) {
    return this.assessmentsService.createAssessment(dto, user);
  }

  @UseGuards(AssessmentAccessGuard)
  @Get(':assessmentId')
  getOne(@Param('assessmentId') assessmentId: string) {
    return this.assessmentsService.getAssessmentDetail(assessmentId);
  }

  @UseGuards(AssessmentAccessGuard)
  @Get(':assessmentId/assets')
  listAssets(@Param('assessmentId') assessmentId: string) {
    return this.assessmentsService.listAssets(assessmentId);
  }

  @UseGuards(AssessmentAccessGuard)
  @RequireProjectRoles(ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER)
  @Post(':assessmentId/assets')
  createAsset(
    @Param('assessmentId') assessmentId: string,
    @Body() dto: CreateAssetDto,
    @CurrentUser() user: AuthenticatedPrincipal,
  ) {
    return this.assessmentsService.createAsset(assessmentId, dto, user);
  }
}
