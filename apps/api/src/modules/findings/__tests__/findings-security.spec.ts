import { describe, expect, it } from 'vitest';
import { detectAllowedImageMagic } from '../../storage/storage.service';
import { applyTrueRedaction } from '../security/redaction.util';

describe('Phase 2 AppSec Controls: True Redaction & Image Magic-Byte Validation', () => {
  it('replaces selected ranges and sensitive HTTP headers with literal [REDACTED]', () => {
    const rawHttp = [
      'GET /api/v1/statements/STMT-10042 HTTP/1.1',
      'Host: api.fintrust.example',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secretpayload.sig',
      'Cookie: session_id=super_secret_cookie_value',
      'X-Custom-Token: tok_live_987654321',
    ].join('\n');

    const start = rawHttp.indexOf('tok_live_987654321');
    const end = start + 'tok_live_987654321'.length;

    const result = applyTrueRedaction(rawHttp, {
      ranges: [{ start, end }],
      autoRedactHeaders: true,
    });

    expect(result.isRedacted).toBe(true);
    expect(result.text).not.toContain('secretpayload');
    expect(result.text).not.toContain('super_secret_cookie_value');
    expect(result.text).not.toContain('tok_live_987654321');
    expect(result.text).toContain('Authorization: Bearer [REDACTED]');
    expect(result.text).toContain('Cookie: [REDACTED]');
    expect(result.text).toContain('X-Custom-Token: [REDACTED]');
  });

  it('sanitizes active HTML/script payloads inside PoC text via DOMPurify', () => {
    const malicious = 'Normal text <script>alert(1)</script><img src=x onerror=alert(2)>';
    const result = applyTrueRedaction(malicious);
    expect(result.text).not.toContain('<script>');
    expect(result.text).not.toContain('onerror');
  });

  it('validates PNG/JPEG/WebP magic bytes and rejects SVG/HTML polyglots', () => {
    const pngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);
    const jpegHeader = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01]);
    const webpHeader = Buffer.from('RIFF1234WEBP', 'ascii');
    const svgPayload = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');

    expect(detectAllowedImageMagic(pngHeader)).toBe('png');
    expect(detectAllowedImageMagic(jpegHeader)).toBe('jpeg');
    expect(detectAllowedImageMagic(webpHeader)).toBe('webp');
    expect(detectAllowedImageMagic(svgPayload)).toBeNull();
  });
});
