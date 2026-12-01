import {
  BadRequestException,
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { GlobalRole, ProjectRole } from '@prisma/client';
import { Request } from 'express';
import { PrismaService } from '../../../prisma/prisma.service';
import { AuthenticatedPrincipal, PROJECT_ROLES_KEY } from '../decorators/auth.decorators';

/**
 * Project-Level RBAC & Multi-Tenant Client Isolation Guard
 * --------------------------------------------------------
 * - Global ADMIN has full platform access.
 * - Non-admin users MUST be listed in `assessment_members` for the target assessmentId.
 * - Global CLIENT users are additionally locked to:
 *     1) Assessments belonging to their own `organizationId` (tenant isolation).
 *     2) Strictly `CLIENT_VIEWER` read-only permissions (never pentester write roles).
 */
@Injectable()
export class AssessmentAccessGuard implements CanActivate {
  constructor(
    private readonly prisma: PrismaService,
    private readonly reflector: Reflector,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const allowedProjectRoles = this.reflector.getAllAndOverride<ProjectRole[]>(
      PROJECT_ROLES_KEY,
      [context.getHandler(), context.getClass()],
    );

    const request = context.switchToHttp().getRequest<
      Request & {
        user?: AuthenticatedPrincipal;
        projectRole?: ProjectRole;
      }
    >();

    const user = request.user;
    if (!user) {
      throw new ForbiddenException('Authentication required');
    }

    const rawAssessmentId = request.params?.assessmentId ?? request.params?.id;
    const assessmentId = Array.isArray(rawAssessmentId) ? rawAssessmentId[0] : rawAssessmentId;
    if (!assessmentId) {
      throw new BadRequestException('Missing assessmentId route parameter');
    }

    // Global Admin bypasses project membership restrictions
    if (user.role === GlobalRole.ADMIN) {
      request.projectRole = ProjectRole.REVIEWER;
      return true;
    }

    const membership = await this.prisma.assessmentMember.findUnique({
      where: {
        assessmentId_userId: {
          assessmentId,
          userId: user.sub,
        },
      },
      include: {
        assessment: {
          select: { organizationId: true },
        },
      },
    });

    if (!membership) {
      throw new ForbiddenException('You are not assigned to this assessment');
    }

    // Enforce strict tenant isolation for Client accounts
    if (user.role === GlobalRole.CLIENT) {
      if (!user.organizationId || membership.assessment.organizationId !== user.organizationId) {
        throw new ForbiddenException('Cross-organization assessment access denied');
      }
      if (membership.projectRole !== ProjectRole.CLIENT_VIEWER) {
        throw new ForbiddenException('Client accounts are restricted to read-only viewer role');
      }
    }

    if (allowedProjectRoles && allowedProjectRoles.length > 0) {
      if (!allowedProjectRoles.includes(membership.projectRole)) {
        throw new ForbiddenException('Insufficient project-level role for this action');
      }
    }

    request.projectRole = membership.projectRole;
    return true;
  }
}
