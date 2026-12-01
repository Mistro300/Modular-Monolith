import { ScanSourceTool } from '@vulnops/shared-types';
import { BurpXmlAdapter } from './adapters/burp.adapter';
import { NmapXmlAdapter } from './adapters/nmap.adapter';
import { OwaspZapAdapter } from './adapters/owasp-zap.adapter';
import { computeFindingFingerprint } from './deduplicator/fingerprint';
import {
  defaultCvssVectorForSeverity,
  mapCweToOwasp2021,
  normalizeCweId,
} from './normalizer/cwe-owasp-mapper';
import { assertSafeXmlInput, parseXmlSafely, XmlSecurityError } from './security/xml-guard';
import { ScanParserAdapter, ScanParseResult } from './types';

export class ScanParserEngine {
  private readonly adapters = new Map<ScanSourceTool, ScanParserAdapter>();

  constructor(
    adapters: ScanParserAdapter[] = [
      new NmapXmlAdapter(),
      new BurpXmlAdapter(),
      new OwaspZapAdapter(),
    ],
  ) {
    for (const adapter of adapters) {
      this.adapters.set(adapter.tool, adapter);
    }
  }

  parse(tool: ScanSourceTool, rawContent: string): ScanParseResult {
    const adapter = this.adapters.get(tool);
    if (!adapter) {
      throw new Error(`Unsupported scan source tool: ${tool}`);
    }
    return adapter.parse(rawContent);
  }
}

export const defaultScanParserEngine = new ScanParserEngine();

export {
  BurpXmlAdapter,
  NmapXmlAdapter,
  OwaspZapAdapter,
  XmlSecurityError,
  assertSafeXmlInput,
  computeFindingFingerprint,
  defaultCvssVectorForSeverity,
  mapCweToOwasp2021,
  normalizeCweId,
  parseXmlSafely,
};
export * from './types';
