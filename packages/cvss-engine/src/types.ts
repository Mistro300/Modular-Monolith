import { Severity } from '@vulnops/shared-types';

export type CvssVersionKey = '3.1' | '4.0';

// CVSS v3.1 Base Metrics
export type AttackVector = 'N' | 'A' | 'L' | 'P';
export type AttackComplexity = 'L' | 'H';
export type PrivilegesRequired = 'N' | 'L' | 'H';
export type UserInteraction = 'N' | 'R';
export type Scope = 'U' | 'C';
export type ImpactMetric = 'N' | 'L' | 'H';

// CVSS v3.1 Temporal Metrics
export type ExploitCodeMaturity = 'X' | 'U' | 'P' | 'F' | 'H';
export type RemediationLevel = 'X' | 'O' | 'T' | 'W' | 'U';
export type ReportConfidence = 'X' | 'U' | 'R' | 'C';

// CVSS v3.1 Environmental Metrics
export type SecurityRequirement = 'X' | 'L' | 'M' | 'H';
export type ModifiedAttackVector = 'X' | AttackVector;
export type ModifiedAttackComplexity = 'X' | AttackComplexity;
export type ModifiedPrivilegesRequired = 'X' | PrivilegesRequired;
export type ModifiedUserInteraction = 'X' | UserInteraction;
export type ModifiedScope = 'X' | Scope;
export type ModifiedImpactMetric = 'X' | ImpactMetric;

export interface Cvss31Metrics {
  // Base (required)
  AV: AttackVector;
  AC: AttackComplexity;
  PR: PrivilegesRequired;
  UI: UserInteraction;
  S: Scope;
  C: ImpactMetric;
  I: ImpactMetric;
  A: ImpactMetric;

  // Temporal (optional)
  E?: ExploitCodeMaturity;
  RL?: RemediationLevel;
  RC?: ReportConfidence;

  // Environmental (optional)
  CR?: SecurityRequirement;
  IR?: SecurityRequirement;
  AR?: SecurityRequirement;
  MAV?: ModifiedAttackVector;
  MAC?: ModifiedAttackComplexity;
  MPR?: ModifiedPrivilegesRequired;
  MUI?: ModifiedUserInteraction;
  MS?: ModifiedScope;
  MC?: ModifiedImpactMetric;
  MI?: ModifiedImpactMetric;
  MA?: ModifiedImpactMetric;
}

export interface CvssCalculationResult {
  version: CvssVersionKey;
  vectorString: string;
  baseScore: number;
  temporalScore: number | null;
  environmentalScore: number | null;
  /** Precedence strictly enforced: Environmental > Temporal > Base */
  finalScore: number;
  severity: Severity;
  impactSubScore: number;
  exploitabilitySubScore: number;
  metrics: Cvss31Metrics;
}

export interface CvssStrategy {
  readonly version: CvssVersionKey;
  canHandle(vectorString: string): boolean;
  calculateFromVector(vectorString: string): CvssCalculationResult;
}
