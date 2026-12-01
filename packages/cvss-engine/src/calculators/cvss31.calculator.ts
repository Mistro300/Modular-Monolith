import { Severity } from '@vulnops/shared-types';
import {
  AttackComplexity,
  AttackVector,
  Cvss31Metrics,
  CvssCalculationResult,
  CvssStrategy,
  ExploitCodeMaturity,
  ImpactMetric,
  PrivilegesRequired,
  RemediationLevel,
  ReportConfidence,
  Scope,
  SecurityRequirement,
  UserInteraction,
} from '../types';
import { parseCvss31Vector, serializeCvss31Metrics } from '../parsers/cvss31.parser';
import { cvssRoundUp } from './roundup';

const WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 } satisfies Record<AttackVector, number>,
  AC: { L: 0.77, H: 0.44 } satisfies Record<AttackComplexity, number>,
  PR_UNCHANGED: { N: 0.85, L: 0.62, H: 0.27 } satisfies Record<PrivilegesRequired, number>,
  PR_CHANGED: { N: 0.85, L: 0.68, H: 0.5 } satisfies Record<PrivilegesRequired, number>,
  UI: { N: 0.85, R: 0.62 } satisfies Record<UserInteraction, number>,
  IMPACT: { N: 0.0, L: 0.22, H: 0.56 } satisfies Record<ImpactMetric, number>,
  E: { X: 1.0, U: 0.91, P: 0.94, F: 0.97, H: 1.0 } satisfies Record<ExploitCodeMaturity, number>,
  RL: { X: 1.0, O: 0.95, T: 0.96, W: 0.97, U: 1.0 } satisfies Record<RemediationLevel, number>,
  RC: { X: 1.0, U: 0.92, R: 0.96, C: 1.0 } satisfies Record<ReportConfidence, number>,
  REQ: { X: 1.0, L: 0.5, M: 1.0, H: 1.5 } satisfies Record<SecurityRequirement, number>,
};

export function scoreToSeverity(score: number): Severity {
  if (score <= 0) return Severity.INFO;
  if (score < 4.0) return Severity.LOW;
  if (score < 7.0) return Severity.MEDIUM;
  if (score < 9.0) return Severity.HIGH;
  return Severity.CRITICAL;
}

export function calculateCvss31FromMetrics(metrics: Cvss31Metrics): CvssCalculationResult {
  const vectorString = serializeCvss31Metrics(metrics);

  // 1. Base Score
  const av = WEIGHTS.AV[metrics.AV];
  const ac = WEIGHTS.AC[metrics.AC];
  const pr =
    metrics.S === 'C' ? WEIGHTS.PR_CHANGED[metrics.PR] : WEIGHTS.PR_UNCHANGED[metrics.PR];
  const ui = WEIGHTS.UI[metrics.UI];

  const c = WEIGHTS.IMPACT[metrics.C];
  const i = WEIGHTS.IMPACT[metrics.I];
  const a = WEIGHTS.IMPACT[metrics.A];

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    metrics.S === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  const exploitability = 8.22 * av * ac * pr * ui;

  // Return 0.0 immediately when Impact <= 0 (before applying 1.08 scope multiplier)
  let baseScore: number;
  if (impact <= 0) {
    baseScore = 0.0;
  } else if (metrics.S === 'U') {
    baseScore = cvssRoundUp(Math.min(impact + exploitability, 10));
  } else {
    baseScore = cvssRoundUp(Math.min(1.08 * (impact + exploitability), 10));
  }

  // 2. Temporal Score (only if at least one temporal metric is defined != X)
  const eKey: ExploitCodeMaturity = metrics.E ?? 'X';
  const rlKey: RemediationLevel = metrics.RL ?? 'X';
  const rcKey: ReportConfidence = metrics.RC ?? 'X';
  const hasTemporal = eKey !== 'X' || rlKey !== 'X' || rcKey !== 'X';

  const eWeight = WEIGHTS.E[eKey];
  const rlWeight = WEIGHTS.RL[rlKey];
  const rcWeight = WEIGHTS.RC[rcKey];

  const temporalScore = hasTemporal
    ? cvssRoundUp(baseScore * eWeight * rlWeight * rcWeight)
    : null;

  // 3. Environmental Score (CVSS v3.1 specification with 0.9731 factor & exponent 13)
  const hasEnvironmental = Boolean(
    (metrics.CR && metrics.CR !== 'X') ||
      (metrics.IR && metrics.IR !== 'X') ||
      (metrics.AR && metrics.AR !== 'X') ||
      (metrics.MAV && metrics.MAV !== 'X') ||
      (metrics.MAC && metrics.MAC !== 'X') ||
      (metrics.MPR && metrics.MPR !== 'X') ||
      (metrics.MUI && metrics.MUI !== 'X') ||
      (metrics.MS && metrics.MS !== 'X') ||
      (metrics.MC && metrics.MC !== 'X') ||
      (metrics.MI && metrics.MI !== 'X') ||
      (metrics.MA && metrics.MA !== 'X'),
  );

  let environmentalScore: number | null = null;
  if (hasEnvironmental) {
    const cr = WEIGHTS.REQ[metrics.CR ?? 'X'];
    const ir = WEIGHTS.REQ[metrics.IR ?? 'X'];
    const ar = WEIGHTS.REQ[metrics.AR ?? 'X'];

    const ms: Scope = metrics.MS && metrics.MS !== 'X' ? metrics.MS : metrics.S;
    const mav = WEIGHTS.AV[metrics.MAV && metrics.MAV !== 'X' ? metrics.MAV : metrics.AV];
    const mac = WEIGHTS.AC[metrics.MAC && metrics.MAC !== 'X' ? metrics.MAC : metrics.AC];
    const mprKey = metrics.MPR && metrics.MPR !== 'X' ? metrics.MPR : metrics.PR;
    const mpr = ms === 'C' ? WEIGHTS.PR_CHANGED[mprKey] : WEIGHTS.PR_UNCHANGED[mprKey];
    const mui = WEIGHTS.UI[metrics.MUI && metrics.MUI !== 'X' ? metrics.MUI : metrics.UI];

    const mc = WEIGHTS.IMPACT[metrics.MC && metrics.MC !== 'X' ? metrics.MC : metrics.C];
    const mi = WEIGHTS.IMPACT[metrics.MI && metrics.MI !== 'X' ? metrics.MI : metrics.I];
    const ma = WEIGHTS.IMPACT[metrics.MA && metrics.MA !== 'X' ? metrics.MA : metrics.A];

    const miss = Math.min(1 - (1 - cr * mc) * (1 - ir * mi) * (1 - ar * ma), 0.915);
    const modifiedImpact =
      ms === 'U'
        ? 6.42 * miss
        : 7.52 * (miss - 0.029) - 3.25 * Math.pow(miss * 0.9731 - 0.02, 13);

    const modifiedExploitability = 8.22 * mav * mac * mpr * mui;

    if (modifiedImpact <= 0) {
      environmentalScore = 0.0;
    } else if (ms === 'U') {
      environmentalScore = cvssRoundUp(
        cvssRoundUp(Math.min(modifiedImpact + modifiedExploitability, 10)) *
          eWeight *
          rlWeight *
          rcWeight,
      );
    } else {
      environmentalScore = cvssRoundUp(
        cvssRoundUp(Math.min(1.08 * (modifiedImpact + modifiedExploitability), 10)) *
          eWeight *
          rlWeight *
          rcWeight,
      );
    }
  }

  // Strict Precedence: Environmental > Temporal > Base
  const finalScore = environmentalScore ?? temporalScore ?? baseScore;

  return {
    version: '3.1',
    vectorString,
    baseScore,
    temporalScore,
    environmentalScore,
    finalScore,
    severity: scoreToSeverity(finalScore),
    impactSubScore: Number(Math.max(0, impact).toFixed(2)),
    exploitabilitySubScore: Number(exploitability.toFixed(2)),
    metrics,
  };
}

export class Cvss31Strategy implements CvssStrategy {
  readonly version = '3.1' as const;

  canHandle(vectorString: string): boolean {
    return typeof vectorString === 'string' && vectorString.trim().startsWith('CVSS:3.1/');
  }

  calculateFromVector(vectorString: string): CvssCalculationResult {
    const metrics = parseCvss31Vector(vectorString);
    return calculateCvss31FromMetrics(metrics);
  }
}
