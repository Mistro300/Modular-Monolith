import { Cvss31Strategy, calculateCvss31FromMetrics, scoreToSeverity } from './calculators/cvss31.calculator';
import { cvssRoundUp } from './calculators/roundup';
import { CvssVectorError, parseCvss31Vector, serializeCvss31Metrics } from './parsers/cvss31.parser';
import { Cvss31Metrics, CvssCalculationResult, CvssStrategy } from './types';

/**
 * Strategy Pattern Orchestrator — CVSS v3.1 active, CVSS v4.0 drop-in extensible.
 */
export class CvssEngine {
  private readonly strategies: CvssStrategy[] = [];

  constructor(strategies: CvssStrategy[] = [new Cvss31Strategy()]) {
    this.strategies = strategies;
  }

  registerStrategy(strategy: CvssStrategy): void {
    this.strategies.push(strategy);
  }

  calculate(vectorString: string): CvssCalculationResult {
    const strategy = this.strategies.find((s) => s.canHandle(vectorString));
    if (!strategy) {
      throw new CvssVectorError(
        `No registered CVSS strategy supports vector: "${vectorString}" (supported: ${this.strategies
          .map((s) => s.version)
          .join(', ')})`,
      );
    }
    return strategy.calculateFromVector(vectorString);
  }

  calculateV31Metrics(metrics: Cvss31Metrics): CvssCalculationResult {
    return calculateCvss31FromMetrics(metrics);
  }
}

export const defaultCvssEngine = new CvssEngine();

export {
  Cvss31Strategy,
  CvssVectorError,
  calculateCvss31FromMetrics,
  cvssRoundUp,
  parseCvss31Vector,
  scoreToSeverity,
  serializeCvss31Metrics,
};
export * from './types';
