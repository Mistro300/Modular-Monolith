import { ExecutionContext, ForbiddenException, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Reflector } from '@nestjs/core';
import { JwtService } from '@nestjs/jwt';
import { GlobalRole, ProjectRole } from '@prisma/client';
import { describe, expect, it, vi } from 'vitest';
import { validateEnv } from '../../../config/env.validation';
import { AuthService } from '../auth.service';
import { PasswordService } from '../crypto/password.service';
import { TotpService } from '../crypto/totp.service';
import { AuthenticatedPrincipal } from '../decorators/auth.decorators';
import { AssessmentAccessGuard } from '../guards/assessment-access.guard';

function createMockConfig(overrides: Record<string, string> = {}): ConfigService {
  const map: Record<string, string> = {
    JWT_ACCESS_SECRET: 'test-access-secret-1234567890abcdef',
    JWT_MFA_PENDING_SECRET: 'test-mfa-pending-secret-abcdef123456',
    MFA_ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    MFA_ISSUER: 'VulnOps Test',
    REFRESH_TOKEN_TTL_DAYS: '7',
    ...overrides,
  };
  return {
    get: (key: string) => map[key],
  } as unknown as ConfigService;
}

describe('Phase 1 Security Controls: Auth, MFA, Refresh Rotation & Project RBAC', () => {
  describe('Environment Config Fail-Closed Validation', () => {
    it('rejects identical JWT access and MFA pending secrets or weak keys', () => {
      const sameSecret = 'a'.repeat(48);
      expect(() =>
        validateEnv({
          NODE_ENV: 'development',
          DATABASE_URL: 'postgresql://u:p@localhost:5433/db',
          JWT_ACCESS_SECRET: sameSecret,
          JWT_MFA_PENDING_SECRET: sameSecret,
          MFA_ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        }),
      ).toThrow(/must be distinct/);

      expect(() =>
        validateEnv({
          NODE_ENV: 'production',
          DATABASE_URL: 'postgresql://u:p@localhost:5433/db',
          JWT_ACCESS_SECRET: 'change_me_to_a_long_secret_string_123456',
          JWT_MFA_PENDING_SECRET: 'another_long_secret_string_abcdef_123456',
          MFA_ENCRYPTION_KEY: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
          COOKIE_SECURE: 'true',
        }),
      ).toThrow(/forbidden in production/);
    });
  });

  describe('PasswordService (OWASP scrypt)', () => {
    it('hashes and verifies passwords using salted scrypt with timingSafeEqual', async () => {
      const svc = new PasswordService();
      const hash1 = await svc.hash('StrongPass#2026');
      const hash2 = await svc.hash('StrongPass#2026');

      expect(hash1).not.toEqual(hash2);
      expect(await svc.verify('StrongPass#2026', hash1)).toBe(true);
      expect(await svc.verify('WrongPass#2026', hash1)).toBe(false);
      expect(await svc.verify('StrongPass#2026', 'malformed-hash')).toBe(false);
    });
  });

  describe('TotpService (RFC 6238 TOTP + AES-256-GCM at rest)', () => {
    it('generates and validates 6-digit TOTP codes and encrypts/decrypts secrets safely', () => {
      const svc = new TotpService(createMockConfig());
      const secret = svc.generateSecret();
      const now = 1_764_580_000_000;
      const code = svc.generateCode(secret, now);

      expect(code).toMatch(/^\d{6}$/);
      expect(svc.verifyCode(secret, code, 1, now)).toBe(true);
      expect(svc.verifyCode(secret, '000000', 0, now)).toBe(code === '000000');

      const uri = svc.buildOtpAuthUri('lead@vulnops.demo', secret);
      expect(uri).toContain('otpauth://totp/');
      expect(uri).toContain(`secret=${secret}`);

      const encrypted = svc.encryptSecret(secret);
      expect(encrypted).not.toContain(secret);
      expect(svc.decryptSecret(encrypted)).toBe(secret);

      // Tampering with GCM ciphertext must throw
      const parts = encrypted.split(':');
      const tampered = `${parts[0]}:${parts[1]}:ff${parts[2].slice(2)}`;
      expect(() => svc.decryptSecret(tampered)).toThrow();
    });
  });

  describe('AuthService Refresh Token Reuse Detection', () => {
    it('revokes entire token family and logs audit alert when a revoked refresh token is replayed', async () => {
      const updateMany = vi.fn().mockResolvedValue({ count: 2 });
      const auditLog = vi.fn().mockResolvedValue(undefined);

      const mockPrisma = {
        refreshToken: {
          findUnique: vi.fn().mockResolvedValue({
            id: 'rt_old_1',
            userId: 'usr_1',
            familyId: 'fam_abc',
            revokedAt: new Date('2026-12-01T10:00:00Z'),
            expiresAt: new Date('2026-12-08T10:00:00Z'),
            user: { id: 'usr_1', isActive: true },
          }),
          updateMany,
        },
      };

      const authService = new AuthService(
        mockPrisma as any,
        new JwtService(),
        createMockConfig(),
        new PasswordService(),
        new TotpService(createMockConfig()),
        { log: auditLog } as any,
      );

      await expect(
        authService.rotateRefreshToken('replayed-raw-token', { ipAddress: '198.51.100.5' }),
      ).rejects.toThrow(UnauthorizedException);

      expect(updateMany).toHaveBeenCalledWith({
        where: { familyId: 'fam_abc', revokedAt: null },
        data: { revokedAt: expect.any(Date) },
      });

      expect(auditLog).toHaveBeenCalledWith(
        expect.objectContaining({
          actorId: 'usr_1',
          action: 'AUTH_REFRESH_TOKEN_REUSE_DETECTED',
          metadata: { familyId: 'fam_abc' },
        }),
      );
    });
  });

  describe('AssessmentAccessGuard (Project RBAC & Multi-Tenant Client Isolation)', () => {
    function buildContext(user: AuthenticatedPrincipal, assessmentId: string): ExecutionContext {
      return {
        getHandler: () => ({}),
        getClass: () => ({}),
        switchToHttp: () => ({
          getRequest: () => ({ user, params: { assessmentId } }),
        }),
      } as unknown as ExecutionContext;
    }

    it('allows CLIENT_VIEWER on own organization assessment for read-only route', async () => {
      const reflector = {
        getAllAndOverride: vi.fn().mockReturnValue([ProjectRole.CLIENT_VIEWER, ProjectRole.PENTESTER]),
      } as unknown as Reflector;

      const prisma = {
        assessmentMember: {
          findUnique: vi.fn().mockResolvedValue({
            projectRole: ProjectRole.CLIENT_VIEWER,
            assessment: { organizationId: 'org_fintrust' },
          }),
        },
      };

      const guard = new AssessmentAccessGuard(prisma as any, reflector);
      const allowed = await guard.canActivate(
        buildContext(
          {
            sub: 'usr_client',
            email: 'client@fintrust.demo',
            role: GlobalRole.CLIENT,
            organizationId: 'org_fintrust',
            mfaVerified: true,
            tokenType: 'access',
          },
          'asmt_1',
        ),
      );
      expect(allowed).toBe(true);
    });

    it('blocks CLIENT user from accessing another organization assessment (cross-tenant isolation)', async () => {
      const reflector = { getAllAndOverride: vi.fn().mockReturnValue(undefined) } as unknown as Reflector;
      const prisma = {
        assessmentMember: {
          findUnique: vi.fn().mockResolvedValue({
            projectRole: ProjectRole.CLIENT_VIEWER,
            assessment: { organizationId: 'org_other_bank' },
          }),
        },
      };

      const guard = new AssessmentAccessGuard(prisma as any, reflector);
      await expect(
        guard.canActivate(
          buildContext(
            {
              sub: 'usr_client',
              email: 'client@fintrust.demo',
              role: GlobalRole.CLIENT,
              organizationId: 'org_fintrust',
              mfaVerified: true,
              tokenType: 'access',
            },
            'asmt_other',
          ),
        ),
      ).rejects.toThrow(ForbiddenException);
    });

    it('blocks CLIENT_VIEWER from pentester write routes', async () => {
      const reflector = {
        getAllAndOverride: vi.fn().mockReturnValue([ProjectRole.LEAD_PENTESTER, ProjectRole.PENTESTER]),
      } as unknown as Reflector;

      const prisma = {
        assessmentMember: {
          findUnique: vi.fn().mockResolvedValue({
            projectRole: ProjectRole.CLIENT_VIEWER,
            assessment: { organizationId: 'org_fintrust' },
          }),
        },
      };

      const guard = new AssessmentAccessGuard(prisma as any, reflector);
      await expect(
        guard.canActivate(
          buildContext(
            {
              sub: 'usr_client',
              email: 'client@fintrust.demo',
              role: GlobalRole.CLIENT,
              organizationId: 'org_fintrust',
              mfaVerified: true,
              tokenType: 'access',
            },
            'asmt_1',
          ),
        ),
      ).rejects.toThrow(ForbiddenException);
    });
  });
});
