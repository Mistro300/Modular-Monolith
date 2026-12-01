import crypto from 'node:crypto';
import { Injectable } from '@nestjs/common';

/**
 * OWASP-aligned password hashing using Node native crypto.scrypt
 * Format: scrypt$N$r$p$saltHex$derivedKeyHex
 */
@Injectable()
export class PasswordService {
  private readonly costN = 16384;
  private readonly blockSizeR = 8;
  private readonly parallelizationP = 1;
  private readonly keyLength = 64;

  async hash(plainPassword: string): Promise<string> {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = await this.deriveKey(plainPassword, salt, this.costN, this.blockSizeR, this.parallelizationP);
    return `scrypt$${this.costN}$${this.blockSizeR}$${this.parallelizationP}$${salt}$${derived.toString('hex')}`;
  }

  async verify(plainPassword: string, storedHash: string): Promise<boolean> {
    const parts = storedHash.split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') {
      return false;
    }

    const n = Number(parts[1]);
    const r = Number(parts[2]);
    const p = Number(parts[3]);
    const salt = parts[4];
    const expectedHex = parts[5];

    if (!Number.isFinite(n) || !Number.isFinite(r) || !Number.isFinite(p) || !salt || !expectedHex) {
      return false;
    }

    const derived = await this.deriveKey(plainPassword, salt, n, r, p);
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    if (derived.length !== expectedBuf.length) {
      return false;
    }
    return crypto.timingSafeEqual(derived, expectedBuf);
  }

  private deriveKey(password: string, salt: string, N: number, r: number, p: number): Promise<Buffer> {
    return new Promise((resolve, reject) => {
      crypto.scrypt(password, salt, this.keyLength, { N, r, p }, (err, derivedKey) => {
        if (err) reject(err);
        else resolve(derivedKey);
      });
    });
  }
}
