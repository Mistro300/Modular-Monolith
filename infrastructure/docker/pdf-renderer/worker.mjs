/**
 * Air-Gapped Playwright PDF Renderer Worker
 * -----------------------------------------
 * Runs inside Docker with:
 *   - network_mode: "none" (zero outbound/inbound TCP -> SSRF impossible)
 *   - read_only: true rootfs + cap_drop: ALL + non-root pwuser
 *
 * Protocol:
 *   1. Trusted API Worker writes a sanitized, self-contained HTML bundle
 *      (with EXIF-stripped Base64 Data URI images, embedded local fonts,
 *      DOMPurify-cleaned PoCs, and animation: false) to:
 *        /var/spool/pdf-jobs/in/<jobId>.html
 *   2. This worker loads it in headless Chromium with strict request blocking
 *      (allowing ONLY file:// and data: URIs), renders A4 PDF with print CSS,
 *      and atomically writes /var/spool/pdf-jobs/out/<jobId>.pdf.
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { chromium } from 'playwright-core';

const SPOOL_DIR = process.env.PDF_SPOOL_DIR || '/var/spool/pdf-jobs';
const IN_DIR = path.join(SPOOL_DIR, 'in');
const OUT_DIR = path.join(SPOOL_DIR, 'out');
const ERR_DIR = path.join(SPOOL_DIR, 'err');
const POLL_MS = Number(process.env.POLL_INTERVAL_MS || 500);
const TIMEOUT_MS = Number(process.env.RENDER_TIMEOUT_MS || 30000);

async function ensureDirs() {
  await Promise.all([
    fs.mkdir(IN_DIR, { recursive: true }),
    fs.mkdir(OUT_DIR, { recursive: true }),
    fs.mkdir(ERR_DIR, { recursive: true }),
  ]);
}

async function renderJob(browser, htmlFilename) {
  const jobId = path.basename(htmlFilename, '.html');
  // Strict jobId allowlist to prevent path traversal
  if (!/^[a-zA-Z0-9_-]{8,64}$/.test(jobId)) {
    await fs.unlink(path.join(IN_DIR, htmlFilename)).catch(() => {});
    return;
  }

  const inputPath = path.join(IN_DIR, htmlFilename);
  const tmpOutPath = path.join(OUT_DIR, `${jobId}.pdf.tmp`);
  const finalOutPath = path.join(OUT_DIR, `${jobId}.pdf`);
  const errPath = path.join(ERR_DIR, `${jobId}.err.json`);

  const context = await browser.newContext({
    javaScriptEnabled: false,
    bypassCSP: false,
    offline: true,
  });

  try {
    const page = await context.newPage();

    // Defense-in-depth: block all non-local/non-data requests even beyond --network=none
    await page.route('**/*', (route) => {
      const url = route.request().url();
      if (url === pathToFileURL(inputPath).href || url.startsWith('data:')) {
        return route.continue();
      }
      return route.abort('blockedbyclient');
    });

    await page.emulateMedia({ media: 'print' });
    await page.goto(pathToFileURL(inputPath).href, {
      waitUntil: 'load',
      timeout: TIMEOUT_MS,
    });

    await page.pdf({
      path: tmpOutPath,
      format: 'A4',
      printBackground: true,
      preferCSSPageSize: true,
      displayHeaderFooter: false,
    });

    await fs.rename(tmpOutPath, finalOutPath);
  } catch (err) {
    await fs.writeFile(
      errPath,
      JSON.stringify({ jobId, error: err instanceof Error ? err.message : 'PDF render error' }),
      'utf8',
    );
  } finally {
    await context.close();
    await fs.unlink(inputPath).catch(() => {});
  }
}

async function main() {
  await ensureDirs();

  const browser = await chromium.launch({
    headless: true,
    args: [
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--disable-extensions',
      '--disable-background-networking',
      '--no-pings',
    ],
  });

  const shutdown = async () => {
    await browser.close().catch(() => {});
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  console.log(`[pdf-renderer] Listening on air-gapped spool: ${IN_DIR}`);

  while (true) {
    try {
      const files = await fs.readdir(IN_DIR);
      const htmlJobs = files.filter((f) => f.endsWith('.html'));
      for (const jobFile of htmlJobs) {
        await renderJob(browser, jobFile);
      }
    } catch (err) {
      console.error('[pdf-renderer] Poll cycle error:', err);
    }
    await new Promise((r) => setTimeout(r, POLL_MS));
  }
}

main().catch((err) => {
  console.error('[pdf-renderer] Fatal startup error:', err);
  process.exit(1);
});
