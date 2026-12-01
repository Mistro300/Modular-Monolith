import crypto from 'node:crypto';
import {
  BadRequestException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService, JwtSignOptions } from '@nestjs/jwt';
import { User } from '@prisma/client';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { PasswordService } from './crypto/password.service';
import { TotpService } from './crypto/totp.service';
import { AuthenticatedPrincipal } from './decorators/auth.decorators';

export interface RequestMeta {
  ipAddress?: string;
  userAgent?: string;
}

export interface SessionTokensResult {
  mfaRequired: false;
  accessToken: string;
  refreshToken: string;
  user: {
    id: string;
    email: string;
    fullName: string;
    role: User['role'];
    organizationId: string | null;
    mfaEnabled: boolean;
  };
}

export interface MfaChallengeResult {
  mfaRequired: true;
  mfaPendingToken: string;
}

@Injectable()
export class AuthService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly jwtService: JwtService,
    private readonly config: ConfigService,
    private readonly passwordService: PasswordService,
    private readonly totpService: TotpService,
    private readonly auditService: AuditService,
  ) {}

  async login(
    email: string,
    password: string,
    meta: RequestMeta,
  ): Promise<SessionTokensResult | MfaChallengeResult> {
    const normalizedEmail = email.trim().toLowerCase();
    const user = await this.prisma.user.findUnique({ where: { email: normalizedEmail } });

    if (!user || !user.isActive) {
      await this.auditService.log({
        action: 'AUTH_LOGIN_FAILED',
        entityType: 'User',
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        metadata: { email: normalizedEmail, reason: 'USER_NOT_FOUND_OR_INACTIVE' },
      });
      throw new UnauthorizedException('Invalid email or password');
    }

    const validPassword = await this.passwordService.verify(password, user.passwordHash);
    if (!validPassword) {
      await this.auditService.log({
        actorId: user.id,
        action: 'AUTH_LOGIN_FAILED',
        entityType: 'User',
        entityId: user.id,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        metadata: { reason: 'INVALID_PASSWORD' },
      });
      throw new UnauthorizedException('Invalid email or password');
    }

    if (user.mfaEnabled) {
      const mfaPendingToken = await this.jwtService.signAsync(
        {
          sub: user.id,
          tokenType: 'mfa_pending',
        },
        {
          secret: this.config.get<string>('JWT_MFA_PENDING_SECRET'),
          expiresIn: (this.config.get<string>('JWT_MFA_PENDING_EXPIRES_IN') ?? '5m') as JwtSignOptions['expiresIn'],
        },
      );

      await this.auditService.log({
        actorId: user.id,
        action: 'AUTH_MFA_CHALLENGE_ISSUED',
        entityType: 'User',
        entityId: user.id,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
      });

      return { mfaRequired: true, mfaPendingToken };
    }

    return this.issueSession(user, false, meta);
  }

  async verifyMfaLogin(
    mfaPendingToken: string,
    totpCode: string,
    meta: RequestMeta,
  ): Promise<SessionTokensResult> {
    let payload: { sub: string; tokenType: string };
    try {
      payload = await this.jwtService.verifyAsync(mfaPendingToken, {
        secret: this.config.get<string>('JWT_MFA_PENDING_SECRET'),
      });
    } catch {
      throw new UnauthorizedException('MFA challenge token is invalid or expired');
    }

    if (payload.tokenType !== 'mfa_pending') {
      throw new UnauthorizedException('Invalid MFA challenge token');
    }

    const user = await this.prisma.user.findUnique({ where: { id: payload.sub } });
    if (!user || !user.isActive || !user.mfaEnabled || !user.mfaSecretEncrypted) {
      throw new UnauthorizedException('MFA verification cannot be completed');
    }

    const plainSecret = this.totpService.decryptSecret(user.mfaSecretEncrypted);
    const isCodeValid = this.totpService.verifyCode(plainSecret, totpCode);
    if (!isCodeValid) {
      await this.auditService.log({
        actorId: user.id,
        action: 'AUTH_MFA_LOGIN_FAILED',
        entityType: 'User',
        entityId: user.id,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
      });
      throw new UnauthorizedException('Invalid TOTP code');
    }

    return this.issueSession(user, true, meta);
  }

  /**
   * Rotating Refresh Token with Reuse Detection:
   * If a revoked refresh token is presented, revoke the entire token family immediately.
   */
  async rotateRefreshToken(
    rawRefreshToken: string,
    meta: RequestMeta,
  ): Promise<SessionTokensResult> {
    if (!rawRefreshToken) {
      throw new UnauthorizedException('Missing refresh token');
    }

    const tokenHash = this.sha256(rawRefreshToken);
    const existing = await this.prisma.refreshToken.findUnique({
      where: { tokenHash },
      include: { user: true },
    });

    if (!existing) {
      throw new UnauthorizedException('Invalid refresh token');
    }

    // Reuse detection: token was already rotated/revoked -> compromise suspected!
    if (existing.revokedAt) {
      await this.prisma.refreshToken.updateMany({
        where: { familyId: existing.familyId, revokedAt: null },
        data: { revokedAt: new Date() },
      });

      await this.auditService.log({
        actorId: existing.userId,
        action: 'AUTH_REFRESH_TOKEN_REUSE_DETECTED',
        entityType: 'RefreshToken',
        entityId: existing.id,
        ipAddress: meta.ipAddress,
        userAgent: meta.userAgent,
        metadata: { familyId: existing.familyId },
      });

      throw new UnauthorizedException('Refresh token reuse detected; session family revoked');
    }

    if (existing.expiresAt <= new Date() || !existing.user.isActive) {
      throw new UnauthorizedException('Refresh token expired or user inactive');
    }

    // Revoke current token and issue replacement within the same family
    await this.prisma.refreshToken.update({
      where: { id: existing.id },
      data: { revokedAt: new Date() },
    });

    return this.issueSession(existing.user, existing.user.mfaEnabled, meta, existing.familyId);
  }

  async logout(rawRefreshToken: string | undefined, actorId: string | undefined, meta: RequestMeta): Promise<void> {
    let resolvedActorId = actorId ?? null;
    if (rawRefreshToken) {
      const tokenHash = this.sha256(rawRefreshToken);
      const tokenRecord = await this.prisma.refreshToken.findUnique({ where: { tokenHash } });
      if (tokenRecord) {
        resolvedActorId = resolvedActorId ?? tokenRecord.userId;
        await this.prisma.refreshToken.updateMany({
          where: { familyId: tokenRecord.familyId, revokedAt: null },
          data: { revokedAt: new Date() },
        });
      }
    }

    await this.auditService.log({
      actorId: resolvedActorId,
      action: 'AUTH_LOGOUT',
      entityType: 'User',
      entityId: resolvedActorId,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
    });
  }

  async setupMfa(userId: string, meta: RequestMeta): Promise<{ otpauthUri: string; manualSecret: string }> {
    const user = await this.prisma.user.findUnique({ where: { id: userId } });
    if (!user) {
      throw new UnauthorizedException('User not found');
    }
    if (user.mfaEnabled) {
      throw new BadRequestException('MFA is already enabled for this account');
    }

    const secret = this.totpService.generateSecret();
    const encrypted = this.totpService.encryptSecret(secret);

    await this.prisma.user.update({
      where: { id: userId },
      data: { mfaSecretEncrypted: encrypted, mfaEnabled: false },
    });

    await this.auditService.log({
      actorId: userId,
      action: 'AUTH_MFA_SETUP_INITIATED',
      entityType: 'User',
      entityId: userId,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
    });

    return {
      otpauthUri: this.totpService.buildOtpAuthUri(user.email, secret),
      manualSecret: secret,
    };
  }

  async confirmMfaSetup(userId: string, totpCode: string, meta: RequestMeta): Promise<{ mfaEnabled: true }> {
    const user = await this.prisma.user.findUnique({ where: { id: userId } });
    if (!user || !user.mfaSecretEncrypted) {
      throw new BadRequestException('MFA setup has not been initiated');
    }

    const plainSecret = this.totpService.decryptSecret(user.mfaSecretEncrypted);
    if (!this.totpService.verifyCode(plainSecret, totpCode)) {
      throw new UnauthorizedException('Invalid TOTP verification code');
    }

    await this.prisma.user.update({
      where: { id: userId },
      data: { mfaEnabled: true },
    });

    await this.auditService.log({
      actorId: userId,
      action: 'AUTH_MFA_ENABLED',
      entityType: 'User',
      entityId: userId,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
    });

    return { mfaEnabled: true };
  }

  async disableMfa(
    userId: string,
    currentPassword: string,
    totpCode: string,
    meta: RequestMeta,
  ): Promise<{ mfaEnabled: false }> {
    const user = await this.prisma.user.findUnique({ where: { id: userId } });
    if (!user || !user.mfaEnabled || !user.mfaSecretEncrypted) {
      throw new BadRequestException('MFA is not currently enabled');
    }

    const passwordValid = await this.passwordService.verify(currentPassword, user.passwordHash);
    if (!passwordValid) {
      throw new UnauthorizedException('Invalid current password');
    }

    const plainSecret = this.totpService.decryptSecret(user.mfaSecretEncrypted);
    if (!this.totpService.verifyCode(plainSecret, totpCode)) {
      throw new UnauthorizedException('Invalid TOTP code');
    }

    await this.prisma.user.update({
      where: { id: userId },
      data: { mfaEnabled: false, mfaSecretEncrypted: null },
    });

    await this.auditService.log({
      actorId: userId,
      action: 'AUTH_MFA_DISABLED',
      entityType: 'User',
      entityId: userId,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
    });

    return { mfaEnabled: false };
  }

  async getProfile(userId: string) {
    const user = await this.prisma.user.findUnique({
      where: { id: userId },
      select: {
        id: true,
        email: true,
        fullName: true,
        role: true,
        organizationId: true,
        mfaEnabled: true,
        lastLoginAt: true,
        organization: {
          select: { id: true, name: true },
        },
        assessmentMembers: {
          select: {
            assessmentId: true,
            projectRole: true,
          },
        },
      },
    });
    if (!user) {
      throw new UnauthorizedException('User profile not found');
    }
    return user;
  }

  private async issueSession(
    user: User,
    mfaVerified: boolean,
    meta: RequestMeta,
    existingFamilyId?: string,
  ): Promise<SessionTokensResult> {
    const principal: AuthenticatedPrincipal = {
      sub: user.id,
      email: user.email,
      role: user.role,
      organizationId: user.organizationId,
      mfaVerified,
      tokenType: 'access',
    };

    const accessToken = await this.jwtService.signAsync(principal, {
      secret: this.config.get<string>('JWT_ACCESS_SECRET'),
      expiresIn: (this.config.get<string>('JWT_ACCESS_EXPIRES_IN') ?? '15m') as JwtSignOptions['expiresIn'],
    });

    const rawRefreshToken = crypto.randomBytes(48).toString('base64url');
    const familyId = existingFamilyId ?? crypto.randomUUID();
    const ttlDays = Number(this.config.get<string>('REFRESH_TOKEN_TTL_DAYS') ?? 7);
    const expiresAt = new Date(Date.now() + ttlDays * 24 * 60 * 60 * 1000);

    await this.prisma.refreshToken.create({
      data: {
        userId: user.id,
        tokenHash: this.sha256(rawRefreshToken),
        familyId,
        ipAddress: meta.ipAddress ?? null,
        userAgent: meta.userAgent ?? null,
        expiresAt,
      },
    });

    await this.prisma.user.update({
      where: { id: user.id },
      data: { lastLoginAt: new Date() },
    });

    await this.auditService.log({
      actorId: user.id,
      action: existingFamilyId ? 'AUTH_TOKEN_ROTATED' : 'AUTH_LOGIN_SUCCESS',
      entityType: 'User',
      entityId: user.id,
      ipAddress: meta.ipAddress,
      userAgent: meta.userAgent,
      metadata: { mfaVerified, familyId },
    });

    return {
      mfaRequired: false,
      accessToken,
      refreshToken: rawRefreshToken,
      user: {
        id: user.id,
        email: user.email,
        fullName: user.fullName,
        role: user.role,
        organizationId: user.organizationId,
        mfaEnabled: user.mfaEnabled,
      },
    };
  }

  private sha256(value: string): string {
    return crypto.createHash('sha256').update(value).digest('hex');
  }
}
