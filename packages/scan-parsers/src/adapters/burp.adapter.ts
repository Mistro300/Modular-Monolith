import { ScanSourceTool, Severity } from '@vulnops/shared-types';
import { computeFindingFingerprint } from '../deduplicator/fingerprint';
import {
  defaultCvssVectorForSeverity,
  mapCweToOwasp2021,
  normalizeCweId,
} from '../normalizer/cwe-owasp-mapper';
import { parseXmlSafely, stripHtmlTags } from '../security/xml-guard';
import {
  ParsedDiscoveredAsset,
  ParsedStagingFinding,
  ScanParserAdapter,
  ScanParseResult,
} from '../types';

function toArray<T>(val: T | T[] | undefined | null): T[] {
  if (!val) return [];
  return Array.isArray(val) ? val : [val];
}

function mapBurpSeverity(raw: string | undefined): Severity {
  const s = (raw ?? '').trim().toLowerCase();
  if (s === 'critical') return Severity.CRITICAL;
  if (s === 'high') return Severity.HIGH;
  if (s === 'medium') return Severity.MEDIUM;
  if (s === 'low') return Severity.LOW;
  return Severity.INFO;
}

function decodeBurpHttpBlob(node: any): string | undefined {
  if (!node) return undefined;
  const text = typeof node === 'string' ? node : node['#text'];
  if (!text) return undefined;
  const isBase64 = typeof node === 'object' && node['@_base64'] === 'true';
  if (isBase64) {
    return Buffer.from(String(text), 'base64').toString('utf8');
  }
  return String(text);
}

export class BurpXmlAdapter implements ScanParserAdapter {
  readonly tool = ScanSourceTool.BURP;

  parse(rawXml: string): ScanParseResult {
    const doc = parseXmlSafely<any>(rawXml);
    const issuesNode = doc?.issues;
    if (!issuesNode) {
      throw new Error('Invalid Burp Suite XML: missing <issues> root element');
    }

    const assetMap = new Map<string, ParsedDiscoveredAsset>();
    const findings: ParsedStagingFinding[] = [];

    for (const issue of toArray<any>(issuesNode.issue)) {
      const title = stripHtmlTags(issue.name) || 'Unnamed Burp Issue';
      const hostNode = issue.host;
      const hostUrl =
        typeof hostNode === 'string' ? hostNode : String(hostNode?.['#text'] ?? 'unknown-host');
      const path = String(issue.path ?? issue.location ?? '/');
      const endpoint = `${hostUrl.replace(/\/+$/, '')}${path.startsWith('/') ? path : `/${path}`}`;

      if (!assetMap.has(hostUrl)) {
        assetMap.set(hostUrl, {
          identifier: hostUrl,
          assetType: hostUrl.includes('api.') ? 'API' : 'WEB_APP',
          port: hostUrl.startsWith('https://') ? 443 : 80,
          service: hostUrl.startsWith('https://') ? 'https' : 'http',
        });
      }

      const severity = mapBurpSeverity(issue.severity);
      const cweId = normalizeCweId(issue.vulnerabilityClassifications);
      const owaspCategory = mapCweToOwasp2021(cweId, title);

      const description =
        stripHtmlTags(issue.issueDetail) ||
        stripHtmlTags(issue.issueBackground) ||
        `Imported from Burp Suite scan at ${endpoint}.`;

      const remediation =
        stripHtmlTags(issue.remediationDetail) ||
        stripHtmlTags(issue.remediationBackground) ||
        'Review affected endpoint and implement OWASP-recommended security controls.';

      const reqResp = toArray<any>(issue.requestresponse)[0];
      const evidenceHttpRequest = decodeBurpHttpBlob(reqResp?.request);
      const evidenceHttpResponse = decodeBurpHttpBlob(reqResp?.response);

      findings.push({
        title,
        owaspCategory,
        cweId,
        cvssVector: defaultCvssVectorForSeverity(severity),
        estimatedSeverity: severity,
        affectedAssetRef: hostUrl,
        affectedEndpoint: endpoint,
        description,
        remediation,
        evidenceHttpRequest,
        evidenceHttpResponse,
        rawPayloadJson: {
          serialNumber: issue.serialNumber,
          type: issue.type,
          confidence: issue.confidence,
          host: hostUrl,
          path,
        },
        fingerprintHash: computeFindingFingerprint({ title, cweId, endpoint }),
      });
    }

    return {
      sourceTool: this.tool,
      assets: [...assetMap.values()],
      findings,
    };
  }
}
