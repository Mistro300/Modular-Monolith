import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Post,
  Req,
  Res,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Throttle } from '@nestjs/throttler';
import { Request, Response } from 'express';
import { AuthService, RequestMeta } from './auth.service';
import {
  AuthenticatedPrincipal,
  CurrentUser,
  Public,
} from './decorators/auth.decorators';
import {
  ConfirmMfaSetupDto,
  DisableMfaDto,
  LoginDto,
  VerifyMfaLoginDto,
} from './dto/auth.dto';

const REFRESH_COOKIE_NAME = 'vulnops_rt';

@Controller('auth')
export class AuthController {
  constructor(
    private readonly authService: AuthService,
    private readonly config: ConfigService,
  ) {}

  @Public()
  @Post('login')
  @HttpCode(HttpStatus.OK)
  @Throttle({ default: { limit: 10, ttl: 60_000 } })
  async login(
    @Body() dto: LoginDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const result = await this.authService.login(dto.email, dto.password, this.extractMeta(req));
    if (result.mfaRequired) {
      return result;
    }

    this.setRefreshCookie(res, result.refreshToken);
    return {
      mfaRequired: false,
      accessToken: result.accessToken,
      user: result.user,
    };
  }

  @Public()
  @Post('mfa/verify-login')
  @HttpCode(HttpStatus.OK)
  @Throttle({ default: { limit: 5, ttl: 60_000 } })
  async verifyMfaLogin(
    @Body() dto: VerifyMfaLoginDto,
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const result = await this.authService.verifyMfaLogin(
      dto.mfaPendingToken,
      dto.totpCode,
      this.extractMeta(req),
    );
    this.setRefreshCookie(res, result.refreshToken);
    return {
      mfaRequired: false,
      accessToken: result.accessToken,
      user: result.user,
    };
  }

  @Public()
  @Post('refresh')
  @HttpCode(HttpStatus.OK)
  @Throttle({ default: { limit: 20, ttl: 60_000 } })
  async refresh(
    @Req() req: Request,
    @Res({ passthrough: true }) res: Response,
  ) {
    const rawCookie = (req.cookies as Record<string, string> | undefined)?.[REFRESH_COOKIE_NAME];
    const result = await this.authService.rotateRefreshToken(rawCookie ?? '', this.extractMeta(req));
    this.setRefreshCookie(res, result.refreshToken);
    return {
      accessToken: result.accessToken,
      user: result.user,
    };
  }

  @Public()
  @Post('logout')
  @HttpCode(HttpStatus.OK)
  async logout(
    @Req() req: Request & { user?: AuthenticatedPrincipal },
    @Res({ passthrough: true }) res: Response,
  ) {
    const rawCookie = (req.cookies as Record<string, string> | undefined)?.[REFRESH_COOKIE_NAME];
    await this.authService.logout(rawCookie, req.user?.sub, this.extractMeta(req));
    this.clearRefreshCookie(res);
    return { ok: true };
  }

  @Get('me')
  async me(@CurrentUser() user: AuthenticatedPrincipal) {
    return this.authService.getProfile(user.sub);
  }

  @Post('mfa/setup')
  @HttpCode(HttpStatus.OK)
  async setupMfa(@CurrentUser() user: AuthenticatedPrincipal, @Req() req: Request) {
    return this.authService.setupMfa(user.sub, this.extractMeta(req));
  }

  @Post('mfa/confirm')
  @HttpCode(HttpStatus.OK)
  async confirmMfa(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body() dto: ConfirmMfaSetupDto,
    @Req() req: Request,
  ) {
    return this.authService.confirmMfaSetup(user.sub, dto.totpCode, this.extractMeta(req));
  }

  @Post('mfa/disable')
  @HttpCode(HttpStatus.OK)
  async disableMfa(
    @CurrentUser() user: AuthenticatedPrincipal,
    @Body() dto: DisableMfaDto,
    @Req() req: Request,
  ) {
    return this.authService.disableMfa(
      user.sub,
      dto.currentPassword,
      dto.totpCode,
      this.extractMeta(req),
    );
  }

  private setRefreshCookie(res: Response, token: string): void {
    const ttlDays = Number(this.config.get<string>('REFRESH_TOKEN_TTL_DAYS') ?? 7);
    const secure = this.config.get<string>('COOKIE_SECURE') === 'true';

    res.cookie(REFRESH_COOKIE_NAME, token, {
      httpOnly: true,
      secure,
      sameSite: 'strict',
      path: '/api/v1/auth',
      maxAge: ttlDays * 24 * 60 * 60 * 1000,
    });
  }

  private clearRefreshCookie(res: Response): void {
    const secure = this.config.get<string>('COOKIE_SECURE') === 'true';
    res.clearCookie(REFRESH_COOKIE_NAME, {
      httpOnly: true,
      secure,
      sameSite: 'strict',
      path: '/api/v1/auth',
    });
  }

  private extractMeta(req: Request): RequestMeta {
    return {
      ipAddress: req.ip,
      userAgent: req.headers['user-agent'],
    };
  }
}
