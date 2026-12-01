import { Severity } from '@vulnops/shared-types';
import { describe, expect, it } from 'vitest';
import {
  CvssEngine,
  CvssVectorError,
  cvssRoundUp,
  defaultCvssEngine,
  parseCvss31Vector,
  serializeCvss31Metrics,
} from '../index';

describe('CVSS v3.1 Engine — Official FIRST.org Specification Compliance', () => {
  describe('Official FIRST.org RoundUp Precision (Appendix A)', () => {
    it('handles IEEE-754 floating-point precision boundaries accurately', () => {
      expect(cvssRoundUp(0)).toBe(0.0);
      expect(cvssRoundUp(4.0)).toBe(4.0);
      expect(cvssRoundUp(4.000000000000001)).toBe(4.0);
      expect(cvssRoundUp(4.02)).toBe(4.1);
      expect(cvssRoundUp(4.0001)).toBe(4.1);
      expect(cvssRoundUp(9.75)).toBe(9.8);
      expect(cvssRoundUp(10.0)).toBe(10.0);
    });
  });

  describe('Official FIRST.org Reference Base Vectors', () => {
    const officialVectors: Array<{ vector: string; expectedBase: number; severity: Severity }> = [
      // Critical (9.0 - 10.0)
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', expectedBase: 10.0, severity: Severity.CRITICAL },
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', expectedBase: 9.8, severity: Severity.CRITICAL },
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', expectedBase: 9.9, severity: Severity.CRITICAL },
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H', expectedBase: 9.1, severity: Severity.CRITICAL },
      // High (7.0 - 8.9)
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N', expectedBase: 8.1, severity: Severity.HIGH },
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H', expectedBase: 8.8, severity: Severity.HIGH },
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', expectedBase: 7.5, severity: Severity.HIGH },
      { vector: 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', expectedBase: 7.8, severity: Severity.HIGH },
      // Medium (4.0 - 6.9)
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', expectedBase: 6.1, severity: Severity.MEDIUM },
      { vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N', expectedBase: 5.9, severity: Severity.MEDIUM },
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', expectedBase: 5.3, severity: Severity.MEDIUM },
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N', expectedBase: 5.4, severity: Severity.MEDIUM },
      // Low (0.1 - 3.9)
      { vector: 'CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N', expectedBase: 1.6, severity: Severity.LOW },
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:U/C:L/I:L/A:N', expectedBase: 3.5, severity: Severity.LOW },
      // Informational / None (Impact <= 0 MUST return 0.0 even when Scope is Changed)
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', expectedBase: 0.0, severity: Severity.INFO },
      { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:N', expectedBase: 0.0, severity: Severity.INFO },
    ];

    for (const tc of officialVectors) {
      it(`calculates ${tc.vector} => ${tc.expectedBase} (${tc.severity})`, () => {
        const res = defaultCvssEngine.calculate(tc.vector);
        expect(res.baseScore).toBe(tc.expectedBase);
        expect(res.finalScore).toBe(tc.expectedBase);
        expect(res.temporalScore).toBeNull();
        expect(res.environmentalScore).toBeNull();
        expect(res.severity).toBe(tc.severity);
      });
    }
  });

  describe('Temporal & Environmental Scores and Precedence (Env > Temp > Base)', () => {
    it('applies Temporal score over Base score when Temporal metrics are defined', () => {
      const res = defaultCvssEngine.calculate(
        'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C',
      );
      expect(res.baseScore).toBe(9.8);
      // 9.8 * 0.94 * 0.95 * 1.0 = 8.7514 -> RoundUp -> 8.8
      expect(res.temporalScore).toBe(8.8);
      expect(res.environmentalScore).toBeNull();
      expect(res.finalScore).toBe(8.8);
      expect(res.severity).toBe(Severity.HIGH);
    });

    it('applies Environmental score over Temporal and Base scores (v3.1 0.9731 & ^13 formula)', () => {
      const res = defaultCvssEngine.calculate(
        'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N/E:P/RL:O/RC:C/CR:H/IR:H/AR:M/MS:C',
      );
      expect(res.baseScore).toBe(5.4);
      expect(res.temporalScore).toBe(4.9);
      expect(res.environmentalScore).not.toBeNull();
      expect(res.finalScore).toBe(res.environmentalScore);
      // Verify exact precedence Environmental > Temporal > Base
      expect(res.finalScore).toBeGreaterThan(res.temporalScore!);
    });

    it('returns Environmental score 0.0 when modified impact metrics are all None', () => {
      const res = defaultCvssEngine.calculate(
        'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/MC:N/MI:N/MA:N',
      );
      expect(res.baseScore).toBe(10.0);
      expect(res.environmentalScore).toBe(0.0);
      expect(res.finalScore).toBe(0.0);
      expect(res.severity).toBe(Severity.INFO);
    });
  });

  describe('Vector Parsing, Serialization Roundtrip, and Validation', () => {
    it('roundtrips structured metrics to canonical vector string omitting X values', () => {
      const metrics = parseCvss31Vector(
        'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:X/RL:O/RC:X',
      );
      const canonical = serializeCvss31Metrics(metrics);
      expect(canonical).toBe('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/RL:O');
    });

    it('rejects malformed, incomplete, duplicate, or invalid vectors', () => {
      expect(() => defaultCvssEngine.calculate('')).toThrow(CvssVectorError);
      expect(() => defaultCvssEngine.calculate('CVSS:2.0/AV:N')).toThrow(CvssVectorError);
      expect(() =>
        defaultCvssEngine.calculate('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H'),
      ).toThrow(/Missing required/);
      expect(() =>
        defaultCvssEngine.calculate('CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
      ).toThrow(/Invalid value/);
      expect(() =>
        defaultCvssEngine.calculate('CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
      ).toThrow(/Duplicate/);
    });

    it('supports registering future CVSS v4.0 strategy cleanly via Strategy Pattern', () => {
      const engine = new CvssEngine();
      engine.registerStrategy({
        version: '4.0',
        canHandle: (v) => v.startsWith('CVSS:4.0/'),
        calculateFromVector: (v) => ({
          version: '4.0',
          vectorString: v,
          baseScore: 9.3,
          temporalScore: null,
          environmentalScore: null,
          finalScore: 9.3,
          severity: Severity.CRITICAL,
          impactSubScore: 0,
          exploitabilitySubScore: 0,
          metrics: { AV: 'N', AC: 'L', PR: 'N', UI: 'N', S: 'U', C: 'H', I: 'H', A: 'H' },
        }),
      });
      const res = engine.calculate('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
      expect(res.version).toBe('4.0');
      expect(res.finalScore).toBe(9.3);
    });
  });
});
