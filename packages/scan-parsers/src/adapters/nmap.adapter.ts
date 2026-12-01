import { ScanSourceTool, Severity } from '@vulnops/shared-types';
import { computeFindingFingerprint } from '../deduplicator/fingerprint';
import {
  defaultCvssVectorForSeverity,
  mapCweToOwasp2021,
} from '../normalizer/cwe-owasp-mapper';
import { parseXmlSafely } from '../security/xml-guard';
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

export class NmapXmlAdapter implements ScanParserAdapter {
  readonly tool = ScanSourceTool.NMAP;

  parse(rawXml: string): ScanParseResult {
    const doc = parseXmlSafely<any>(rawXml);
    const nmaprun = doc?.nmaprun;
    if (!nmaprun) {
      throw new Error('Invalid Nmap XML: missing <nmaprun> root element');
    }

    const assets: ParsedDiscoveredAsset[] = [];
    const findings: ParsedStagingFinding[] = [];

    for (const host of toArray<any>(nmaprun.host)) {
      const addresses = toArray<any>(host.address);
      const ipv4 =
        addresses.find((a) => a?.['@_addrtype'] === 'ipv4')?.['@_addr'] ??
        addresses[0]?.['@_addr'] ??
        'unknown-host';

      const hostname = toArray<any>(host.hostnames?.hostname)[0]?.['@_name'] ?? null;
      const hostLabel = hostname || ipv4;

      const ports = toArray<any>(host.ports?.port);
      for (const port of ports) {
        const state = port?.state?.['@_state'];
        if (state && state !== 'open') continue;

        const portNum = Number(port?.['@_portid']) || undefined;
        const serviceName = port?.service?.['@_name'] ?? 'unknown';
        const product = port?.service?.['@_product'] ?? '';
        const version = port?.service?.['@_version'] ?? '';
        const serviceLabel = [serviceName, product, version].filter(Boolean).join(' ').trim();

        assets.push({
          identifier: ipv4,
          assetType: 'IP_HOST',
          port: portNum,
          service: serviceLabel || serviceName,
        });

        // Analyze NSE scripts attached to open ports
        for (const script of toArray<any>(port?.script)) {
          const scriptId = String(script?.['@_id'] ?? 'nse-script');
          const output = String(script?.['@_output'] ?? '').trim();
          const endpoint = `${ipv4}:${portNum ?? ''}`;

          if (scriptId === 'ssl-enum-ciphers' && /TLSv1\.[01]|SSLv[23]|CBC/i.test(output)) {
            const title = `Weak or Legacy TLS Protocol Detected on ${hostLabel}:${portNum}`;
            const cweId = 'CWE-327';
            findings.push({
              title,
              owaspCategory: mapCweToOwasp2021(cweId, title),
              cweId,
              cvssVector: defaultCvssVectorForSeverity(Severity.MEDIUM),
              estimatedSeverity: Severity.MEDIUM,
              affectedAssetRef: ipv4,
              affectedEndpoint: endpoint,
              description: `Nmap NSE script (${scriptId}) reported legacy TLS protocol or weak cipher support on ${hostLabel} (${endpoint}):\n\n${output}`,
              remediation:
                'Disable TLS 1.0/1.1 and weak CBC ciphers; enforce TLS 1.2+ with modern AEAD cipher suites.',
              rawPayloadJson: { host: ipv4, hostname, port: portNum, scriptId, output },
              fingerprintHash: computeFindingFingerprint({ title, cweId, endpoint }),
            });
          } else if (output) {
            const title = `Nmap NSE Observation (${scriptId}) on ${hostLabel}:${portNum}`;
            const cweId = 'CWE-200';
            findings.push({
              title,
              owaspCategory: mapCweToOwasp2021(cweId, title),
              cweId,
              cvssVector: defaultCvssVectorForSeverity(Severity.INFO),
              estimatedSeverity: Severity.INFO,
              affectedAssetRef: ipv4,
              affectedEndpoint: endpoint,
              description: `Nmap script ${scriptId} output on ${endpoint}:\n\n${output}`,
              remediation: 'Review exposed service configuration and restrict unnecessary network banners.',
              rawPayloadJson: { host: ipv4, hostname, port: portNum, scriptId, output },
              fingerprintHash: computeFindingFingerprint({ title, cweId, endpoint }),
            });
          }
        }

        // Flag exposed cleartext HTTP port 80 as Low/Info configuration observation
        if (portNum === 80 && serviceName === 'http') {
          const title = `Unencrypted HTTP Service Exposed on Port 80 (${hostLabel})`;
          const cweId = 'CWE-319';
          const endpoint = `${ipv4}:80`;
          findings.push({
            title,
            owaspCategory: mapCweToOwasp2021(cweId, title),
            cweId,
            cvssVector: defaultCvssVectorForSeverity(Severity.LOW),
            estimatedSeverity: Severity.LOW,
            affectedAssetRef: ipv4,
            affectedEndpoint: endpoint,
            description: `Nmap detected open TCP port 80 running ${serviceLabel || 'http'} on ${hostLabel} (${ipv4}).`,
            remediation:
              'Enforce permanent HTTP-to-HTTPS (301) redirection and enable Strict-Transport-Security (HSTS).',
            rawPayloadJson: { host: ipv4, hostname, port: 80, service: serviceLabel },
            fingerprintHash: computeFindingFingerprint({ title, cweId, endpoint }),
          });
        }
      }
    }

    return { sourceTool: this.tool, assets, findings };
  }
}
