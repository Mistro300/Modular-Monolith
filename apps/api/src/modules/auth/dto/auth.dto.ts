import { IsEmail, IsString, Length, Matches, MinLength } from 'class-validator';

export class LoginDto {
  @IsEmail()
  email!: string;

  @IsString()
  @MinLength(8)
  password!: string;
}

export class VerifyMfaLoginDto {
  @IsString()
  mfaPendingToken!: string;

  @IsString()
  @Length(6, 6)
  @Matches(/^\d{6}$/, { message: 'TOTP code must be a 6-digit number' })
  totpCode!: string;
}

export class ConfirmMfaSetupDto {
  @IsString()
  @Length(6, 6)
  @Matches(/^\d{6}$/, { message: 'TOTP code must be a 6-digit number' })
  totpCode!: string;
}

export class DisableMfaDto {
  @IsString()
  @MinLength(8)
  currentPassword!: string;

  @IsString()
  @Length(6, 6)
  @Matches(/^\d{6}$/, { message: 'TOTP code must be a 6-digit number' })
  totpCode!: string;
}
