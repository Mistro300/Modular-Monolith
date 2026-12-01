/**
 * Official FIRST.org CVSS v3.1 Appendix A — Floating-Point Precision RoundUp
 * Avoids IEEE-754 drift (e.g., 4.000000000000001 must stay 4.0, while 4.02 -> 4.1).
 */
export function cvssRoundUp(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000.0;
  }
  return (Math.floor(intInput / 10000) + 1) / 10.0;
}
