import { createParamDecorator, ExecutionContext, SetMetadata } from '@nestjs/common';
import { GlobalRole, ProjectRole } from '@prisma/client';

export const IS_PUBLIC_KEY = 'isPublic';
export const ROLES_KEY = 'globalRoles';
export const PROJECT_ROLES_KEY = 'projectRoles';

export interface AuthenticatedPrincipal {
  sub: string;
  email: string;
  role: GlobalRole;
  organizationId: string | null;
  mfaVerified: boolean;
  tokenType: 'access';
}

export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);

export const Roles = (...roles: GlobalRole[]) => SetMetadata(ROLES_KEY, roles);

export const RequireProjectRoles = (...projectRoles: ProjectRole[]) =>
  SetMetadata(PROJECT_ROLES_KEY, projectRoles);

export const CurrentUser = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): AuthenticatedPrincipal => {
    const request = ctx.switchToHttp().getRequest<{ user: AuthenticatedPrincipal }>();
    return request.user;
  },
);
