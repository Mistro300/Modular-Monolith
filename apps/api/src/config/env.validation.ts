/**
 * Fail-closed environment configuration validator for NestJS ConfigModule.
 * Prevents insecure startup with missing, weak, or reused cryptographic secrets.
 */
export function validateEnv(config: Record<string, unknown>): Record<string, unknown> {
  const nodeEnv = String(config.NODE_ENV ?? 'development');

  const requiredStrings = ['DATABASE_URL', 'JWT_ACCESS_SECRET', 'JWT_MFA_PENDING_SECRET', 'MFA_ENCRYPTION_KEY'];
  for (const key of requiredStrings) {
    const value = config[key];
    if (typeof value !== 'string' || value.trim().length === 0) {
      throw new Error(`[ConfigValidation] Missing required environment variable: ${key}`);
    }
  }

  const jwtAccess = String(config.JWT_ACCESS_SECRET);
  const jwtMfa = String(config.JWT_MFA_PENDING_SECRET);
  const mfaKey = String(config.MFA_ENCRYPTION_KEY);

  if (jwtAccess.length < 32) {
    throw new Error('[ConfigValidation] JWT_ACCESS_SECRET must be at least 32 characters');
  }
  if (jwtMfa.length < 32) {
    throw new Error('[ConfigValidation] JWT_MFA_PENDING_SECRET must be at least 32 characters');
  }
  if (jwtAccess === jwtMfa) {
    throw new Error('[ConfigValidation] JWT_MFA_PENDING_SECRET must be distinct from JWT_ACCESS_SECRET');
  }
  if (!/^[0-9a-fA-F]{64}$/.test(mfaKey)) {
    throw new Error('[ConfigValidation] MFA_ENCRYPTION_KEY must be a 64-character hex string (32 bytes)');
  }

  if (nodeEnv === 'production') {
    if (jwtAccess.includes('change_me') || jwtMfa.includes('change_me')) {
      throw new Error('[ConfigValidation] Default placeholder JWT secrets are forbidden in production');
    }
    if (config.COOKIE_SECURE !== 'true') {
      throw new Error('[ConfigValidation] COOKIE_SECURE must be true in production');
    }
  }

  return config;
}
