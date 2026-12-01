import { Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';
import { PasswordService } from './crypto/password.service';
import { TotpService } from './crypto/totp.service';
import { AssessmentAccessGuard } from './guards/assessment-access.guard';
import { JwtAuthGuard } from './guards/jwt-auth.guard';
import { RolesGuard } from './guards/roles.guard';

@Module({
  imports: [JwtModule.register({})],
  controllers: [AuthController],
  providers: [
    AuthService,
    PasswordService,
    TotpService,
    JwtAuthGuard,
    RolesGuard,
    AssessmentAccessGuard,
  ],
  exports: [
    AuthService,
    PasswordService,
    TotpService,
    JwtAuthGuard,
    RolesGuard,
    AssessmentAccessGuard,
    JwtModule,
  ],
})
export class AuthModule {}
