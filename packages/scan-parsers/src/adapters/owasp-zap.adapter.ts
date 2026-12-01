import { ScanSourceTool, Severity } from '@vulnops/shared-types';
import { computeFindingFingerprint } from '../deduplicator/fingerprint';
import {
  defaultCvssVectorForSeverity,
  mapCweToOwasp2021,
  normalizeCweId,
} from '../normalizer/cwe-owasp-mapper';
import { MAX_SCAN_FILE_BYTES, parseXmlSafely, stripHtmlTags, XmlSecurityError } from '../security/xml-guard';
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

function mapZapRiskCode(code: string | number | undefined): Severity {
  switch (String(code ?? '0')) {
    case '3':
      return Severity.HIGH;
    case '2':
      return Severity.MEDIUM;
    case '1':
      return Severity.LOW;
    default:
      return Severity.INFO;
  }
}

export class OwaspZapAdapter implements ScanParserAdapter {
  readonly tool = ScanSourceTool.OWASP_ZAP;

  parse(rawContent: string): ScanParseResult {
    if (!rawContent || !rawContent.trim()) {
      throw new XmlSecurityError('OWASP ZAP report file is empty');
    }
    if (Buffer.byteLength(rawContent, 'utf8') > MAX_SCAN_FILE_BYTES) {
      throw new XmlSecurityError('OWASP ZAP report exceeds 10 MB limit');
    }

    const trimmed = rawContent.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      return this.parseJson(trimmed);
    }
    return this.parseXml(trimmed);
  }

  private parseJson(rawJson: string): ScanParseResult {
    let doc: any;
    try {
      doc = JSON.parse(rawJson);
    } catch (err) {
      throw new Error(`Invalid OWASP ZAP JSON: ${err instanceof Error ? err.message : 'parse error'}`);
    }

    const sites = toArray<any>(doc?.site);
    if (sites.length === 0) {
      throw new Error('Invalid OWASP ZAP JSON: missing "site" array');
    }

    const assets: ParsedDiscoveredAsset[] = [];
    const findings: ParsedStagingFinding[] = [];

    for (const site of sites) {
      const siteUrl = String(site?.['@name'] ?? `https://${site?.['@host'] ?? 'unknown'}`);
      const port = Number(site?.['@port']) || (site?.['@ssl'] === 'true' ? 443 : 80);

      assets.push({
        identifier: siteUrl,
        assetType: siteUrl.includes('api.') ? 'API' : 'WEB_APP',
        port,
        service: site?.['@ssl'] === 'true' ? 'https' : 'http',
      });

      for (const alert of toArray<any>(site?.alerts)) {
        const title = stripHtmlTags(alert.name || alert.alert) || 'Unnamed ZAP Alert';
        const severity = mapZapRiskCode(alert.riskcode);
        const cweId = normalizeCweId(alert.cweid);
        const owaspCategory = mapCweToOwasp2021(cweId, title);
        const firstInstance = toArray<any>(alert.instances)[0];
        const endpoint = String(firstInstance?.uri ?? siteUrl);

        findings.push({
          title,
          owaspCategory,
          cweId,
          cvssVector: defaultCvssVectorForSeverity(severity),
          estimatedSeverity: severity,
          affectedAssetRef: siteUrl,
          affectedEndpoint: endpoint,
          description: stripHtmlTags(alert.desc) || `Imported from OWASP ZAP alert ${alert.pluginid}.`,
          remediation:
            stripHtmlTags(alert.solution) ||
            'Apply OWASP hardening recommendations for the affected endpoint.',
          rawPayloadJson: {
            pluginid: alert.pluginid,
            alertRef: alert.alertRef,
            riskdesc: alert.riskdesc,
            instanceCount: toArray(alert.instances).length,
            uri: endpoint,
          },
          fingerprintHash: computeFindingFingerprint({ title, cweId, endpoint }),
        });
      }
    }

    return { sourceTool: this.tool, assets, findings };
  }

  private parseXml(rawXml: string): ScanParseResult {
    const doc = parseXmlSafely<any>(rawXml);
    const report = doc?.OWASPZAPReport;
    if (!report) {
      throw new Error('Invalid OWASP ZAP XML: missing <OWASPZAPReport> root element');
    }

    const assets: ParsedDiscoveredAsset[] = [];
    const findings: ParsedStagingFinding[] = [];

    for (const site of toArray<any>(report.site)) {
      const siteUrl = String(site?.['@_name'] ?? `https://${site?.['@_host'] ?? 'unknown'}`);
      const port = Number(site?.['@_port']) || 443;
      assets.push({
        identifier: siteUrl,
        assetType: 'WEB_APP',
        port,
        service: site?.['@_ssl'] === 'true' ? 'https' : 'http',
      });

      for (const alert of toArray<any>(site?.alerts?.alertitem)) {
        const title = stripHtmlTags(alert.name || alert.alert) || 'Unnamed ZAP Alert';
        const severity = mapZapRiskCode(alert.riskcode);
        const cweId = normalizeCweId(alert.cweid);
        const owaspCategory = mapCweToOwasp2021(cweId, title);
        const firstInstance = toArray<any>(alert.instances?.instance)[0];
        const endpoint = String(firstInstance?.uri ?? siteUrl);

        findings.push({
          title,
          owaspCategory,
          cweId,
          cvssVector: defaultCvssVectorForSeverity(severity),
          estimatedSeverity: severity,
          affectedAssetRef: siteUrl,
          affectedEndpoint: endpoint,
          description: stripHtmlTags(alert.desc),
          remediation: stripHtmlTags(alert.solution),
          rawPayloadJson: {
            pluginid: alert.pluginid,
            riskdesc: alert.riskdesc,
            uri: endpoint,
          },
          fingerprintHash: computeFindingFingerprint({ title, cweId, endpoint }),
        });
      }
    }

    return { sourceTool: this.tool, assets, findings };
  }
}
