import { ScanSourceTool, Severity } from '@vulnops/shared-types';

export interface ParsedDiscoveredAsset {
  identifier: string;
  assetType: 'WEB_APP' | 'API' | 'IP_HOST' | 'DOMAIN';
  port?: number;
  service?: string;
}

export interface ParsedStagingFinding {
  title: string;
  owaspCategory: string;
  cweId: string | null;
  cvssVector: string;
  estimatedSeverity: Severity;
  affectedAssetRef: string;
  affectedEndpoint: string;
  description: string;
  remediation: string;
  evidenceHttpRequest?: string;
  evidenceHttpResponse?: string;
  rawPayloadJson: Record<string, unknown>;
  fingerprintHash: string;
}

export interface ScanParseResult {
  sourceTool: ScanSourceTool;
  assets: ParsedDiscoveredAsset[];
  findings: ParsedStagingFinding[];
}

export interface ScanParserAdapter {
  readonly tool: ScanSourceTool;
  parse(rawContent: string): ScanParseResult;
}
