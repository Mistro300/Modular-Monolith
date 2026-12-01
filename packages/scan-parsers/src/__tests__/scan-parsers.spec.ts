import fs from 'node:fs';
import path from 'node:path';
import { ScanSourceTool, Severity } from '@vulnops/shared-types';
import { describe, expect, it } from 'vitest';
import {
  computeFindingFingerprint,
  defaultScanParserEngine,
  XmlSecurityError,
} from '../index';

const SAMPLES_DIR = path.resolve(__dirname, '../../../../samples');

describe('Multi-Tool Scan Parsers & XXE/XML Bomb Protection', () => {
  it('parses samples/nmap_demo.xml into discovered assets and TLS/HTTP findings', () => {
    const xml = fs.readFileSync(path.join(SAMPLES_DIR, 'nmap_demo.xml'), 'utf8');
    const result = defaultScanParserEngine.parse(ScanSourceTool.NMAP, xml);

    expect(result.assets.length).toBe(3);
    expect(result.assets.map((a) => a.port)).toEqual([80, 443, 8443]);

    const tlsFinding = result.findings.find((f) => f.cweId === 'CWE-327');
    expect(tlsFinding).toBeDefined();
    expect(tlsFinding?.owaspCategory).toBe('A02:2021');
    expect(tlsFinding?.estimatedSeverity).toBe(Severity.MEDIUM);
  });

  it('parses samples/burp_demo.xml into normalized findings with HTTP Request/Response PoCs', () => {
    const xml = fs.readFileSync(path.join(SAMPLES_DIR, 'burp_demo.xml'), 'utf8');
    const result = defaultScanParserEngine.parse(ScanSourceTool.BURP, xml);

    expect(result.assets.length).toBe(1);
    expect(result.findings.length).toBe(2);

    const hsts = result.findings[0];
    expect(hsts.cweId).toBe('CWE-523');
    expect(hsts.owaspCategory).toBe('A02:2021');
    expect(hsts.estimatedSeverity).toBe(Severity.LOW);
    expect(hsts.evidenceHttpRequest).toContain('GET /dashboard HTTP/1.1');
    expect(hsts.evidenceHttpResponse).toContain('HTTP/1.1 200 OK');
  });

  it('parses samples/zap_demo.json into normalized OWASP ZAP alerts', () => {
    const json = fs.readFileSync(path.join(SAMPLES_DIR, 'zap_demo.json'), 'utf8');
    const result = defaultScanParserEngine.parse(ScanSourceTool.OWASP_ZAP, json);

    expect(result.assets.length).toBe(1);
    expect(result.findings.length).toBe(2);
    expect(result.findings[0].cweId).toBe('CWE-693');
    expect(result.findings[0].owaspCategory).toBe('A05:2021');
    expect(result.findings[0].estimatedSeverity).toBe(Severity.MEDIUM);
  });

  it('blocks XXE (CWE-611) and Billion Laughs XML Bomb (CWE-776) payloads before parsing', () => {
    const xxePayload = `<?xml version="1.0"?>
      <!DOCTYPE issues [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
      <issues><issue><name>&xxe;</name></issue></issues>`;

    const billionLaughs = `<?xml version="1.0"?>
      <!DOCTYPE lolz [
        <!ENTITY lol "lol">
        <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
      ]>
      <nmaprun>&lol2;</nmaprun>`;

    expect(() => defaultScanParserEngine.parse(ScanSourceTool.BURP, xxePayload)).toThrow(
      XmlSecurityError,
    );
    expect(() => defaultScanParserEngine.parse(ScanSourceTool.NMAP, billionLaughs)).toThrow(
      XmlSecurityError,
    );
  });

  it('produces identical deterministic deduplication fingerprints across case and trailing slashes', () => {
    const fp1 = computeFindingFingerprint({
      title: 'Content Security Policy (CSP) Header Not Set',
      cweId: 'CWE-693',
      endpoint: 'https://portal.fintrust.example/dashboard/',
    });
    const fp2 = computeFindingFingerprint({
      title: '  content security policy (csp) header not set  ',
      cweId: 'cwe-693',
      endpoint: 'https://portal.fintrust.example/dashboard',
    });
    expect(fp1).toBe(fp2);
  });
});
