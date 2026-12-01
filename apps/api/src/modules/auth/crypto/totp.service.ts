import crypto from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/**
 * RFC 6238 / RFC 4226 TOTP MFA Service + AES-256-GCM Secret Encryption at Rest
 */
@Injectable()
export class TotpService {
  private readonly encryptionKey: Buffer;
  private readonly issuer: string;

  constructor(private readonly config: ConfigService) {
    const rawHexKey = this.config.get<string>('MFA_ENCRYPTION_KEY');

    if (!rawHexKey || !/^[0-9a-fA-F]{64}$/.test(rawHexKey)) {
      throw new Error('MFA_ENCRYPTION_KEY must be set to a 64-character hex string (32 bytes for AES-256-GCM)');
    }
    this.encryptionKey = Buffer.from(rawHexKey, 'hex');
    this.issuer = this.config.get<string>('MFA_ISSUER') ?? 'VulnOps Audit Platform';
  }

  generateSecret(byteLength = 20): string {
    return this.base32Encode(crypto.randomBytes(byteLength));
  }

  buildOtpAuthUri(email: string, base32Secret: string): string {
    const label = encodeURIComponent(`${this.issuer}:${email}`);
    const issuerParam = encodeURIComponent(this.issuer);
    return `otpauth://totp/${label}?secret=${base32Secret}&issuer=${issuerParam}&algorithm=SHA1&digits=6&period=30`;
  }

  generateCode(base32Secret: string, timestampMs = Date.now(), stepSeconds = 30): string {
    const key = this.base32Decode(base32Secret);
    const counter = Math.floor(timestampMs / 1000 / stepSeconds);
    const counterBuf = Buffer.alloc(8);
    counterBuf.writeBigUInt64BE(BigInt(counter));

    const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);

    return String(binary % 1_000_000).padStart(6, '0');
  }

  verifyCode(base32Secret: string, token: string, window = 1, timestampMs = Date.now()): boolean {
    if (!/^\d{6}$/.test(token)) {
      return false;
    }

    const tokenBuf = Buffer.from(token, 'utf8');
    for (let offset = -window; offset <= window; offset++) {
      const candidate = this.generateCode(base32Secret, timestampMs + offset * 30_000);
      const candidateBuf = Buffer.from(candidate, 'utf8');
      if (crypto.timingSafeEqual(tokenBuf, candidateBuf)) {
        return true;
      }
    }
    return false;
  }

  encryptSecret(plainSecret: string): string {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', this.encryptionKey, iv);
    const encrypted = Buffer.concat([cipher.update(plainSecret, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
  }

  decryptSecret(payload: string): string {
    const [ivHex, tagHex, dataHex] = payload.split(':');
    if (!ivHex || !tagHex || !dataHex) {
      throw new Error('Malformed encrypted MFA secret');
    }
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm',
      this.encryptionKey,
      Buffer.from(ivHex, 'hex'),
    );
    decipher.setAuthTag(Buffer.from(tagHex, 'hex'));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(dataHex, 'hex')),
      decipher.final(),
    ]);
    return decrypted.toString('utf8');
  }

  private base32Encode(buf: Buffer): string {
    let bits = 0;
    let value = 0;
    let output = '';

    for (const byte of buf) {
      value = (value << 8) | byte;
      bits += 8;
      while (bits >= 5) {
        output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) {
      output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
    }
    return output;
  }

  private base32Decode(input: string): Buffer {
    const cleaned = input.toUpperCase().replace(/=+$/, '').replace(/\s+/g, '');
    let bits = 0;
    let value = 0;
    const bytes: number[] = [];

    for (const char of cleaned) {
      const idx = BASE32_ALPHABET.indexOf(char);
      if (idx === -1) {
        throw new Error(`Invalid Base32 character: ${char}`);
      }
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        bytes.push((value >>> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return Buffer.from(bytes);
  }
}
