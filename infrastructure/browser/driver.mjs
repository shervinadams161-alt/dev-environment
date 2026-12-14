// SELF browser driver — executed *inside* a workspace sandbox by infrastructure/browser/driver.py.
//
// Arguments (positional): <mode> <target> <output-dir> [extra...]
//   mode = screenshot | html | console
//   target = URL or a data: URL
//
// Environment:
//   SELF_BROWSER_ROOT   directory containing node_modules/ (playwright-core) and bin/chromium
//   SELF_VIEWPORT       "1280x720" (default)
//   SELF_TIMEOUT_MS     navigation timeout (default 30000)
//   SELF_FULL_PAGE      "1" to capture the full page
//
// Output: one JSON object on stdout describing the result.  Screenshots are written to <output-dir>.
// Everything is captured defensively: a page that fails to load still yields console logs and a
// screenshot of whatever rendered.

import { createRequire } from 'node:module';
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const require = createRequire(import.meta.url);

function fail(reason, extra = {}) {
  process.stdout.write(JSON.stringify({ ok: false, error: reason, ...extra }) + '\n');
  process.exit(0); // exit 0: the *driver* worked, the navigation did not
}

async function main() {
  const [mode = 'screenshot', target = 'about:blank', outDir = '.', ...rest] = process.argv.slice(2);
  const browserRoot = process.env.SELF_BROWSER_ROOT;
  if (!browserRoot) return fail('SELF_BROWSER_ROOT is not set');

  // Chromium's own bundling logic extracts into TMPDIR; inside the sandbox that is a small tmpfs,
  // so the driver points it at the workspace (which has the real disk quota).
  if (process.env.SELF_TMP_DIR) {
    try { mkdirSync(process.env.SELF_TMP_DIR, { recursive: true }); } catch { /* exists */ }
    process.env.TMPDIR = process.env.SELF_TMP_DIR;
  }

  let chromium, playwright;
  try {
    chromium = require(join(browserRoot, 'node_modules', '@sparticuz', 'chromium'));
    playwright = require(join(browserRoot, 'node_modules', 'playwright-core'));
  } catch (error) {
    return fail(`cannot load browser modules: ${error.message}`);
  }

  if (process.env.LD_LIBRARY_PATH) {
    try { chromium.setGraphicsMode = false; } catch { /* optional */ }
  }

  mkdirSync(outDir, { recursive: true });
  const [vw, vh] = (process.env.SELF_VIEWPORT || '1280x720').split('x').map(Number);
  const timeout = Number(process.env.SELF_TIMEOUT_MS || 30000);

  let executablePath;
  try {
    executablePath = await chromium.executablePath();
  } catch (error) {
    return fail(`cannot resolve chromium executable: ${error.message}`);
  }

  const consoleMessages = [];
  const pageErrors = [];
  const requests = [];

  // Certificate handling.
  //  In this environment every TLS connection terminates at the provider's egress proxy, which
  //  re-signs with "E2B Proxy CA".  Chromium does not read NODE_EXTRA_CA_CERTS, and its NSS store
  //  cannot be provisioned without apt.  `SELF_TLS_INSECURE=1` is therefore an explicit, logged,
  //  per-run opt-in — never a default.  It only widens trust for the *browser process inside the
  //  sandbox*, which already has no route except the allowlisting gateway.
  const launchArgs = [...chromium.args, `--window-size=${vw},${vh}`];
  if (process.env.SELF_TLS_INSECURE === '1') {
    launchArgs.push('--ignore-certificate-errors');
  }

  const browser = await playwright.chromium.launch({
    executablePath,
    args: launchArgs,
    headless: true,
    timeout,
  });

  try {
    const context = await browser.newContext({
      viewport: { width: vw, height: vh },
      ignoreHTTPSErrors: false,
      serviceWorkers: 'block',
    });
    const page = await context.newPage();
    page.on('console', (message) =>
      consoleMessages.push({ type: message.type(), text: message.text().slice(0, 2000) }));
    page.on('pageerror', (error) => pageErrors.push(String(error).slice(0, 2000)));
    page.on('requestfailed', (request) =>
      requests.push({ url: request.url().slice(0, 300), failure: request.failure()?.errorText }));

    const started = Date.now();
    let navigationError = null;
    try {
      await page.goto(target, { waitUntil: 'load', timeout });
    } catch (error) {
      navigationError = String(error).slice(0, 500);
    }
    // Always give the renderer a moment to paint, even after a navigation error.
    await page.waitForTimeout(300).catch(() => {});
    const loadMs = Date.now() - started;

    const title = await page.title().catch(() => '');
    const result = {
      ok: true,
      mode,
      target: target.slice(0, 500),
      title,
      url: page.url(),
      load_ms: loadMs,
      navigation_error: navigationError,
      console: consoleMessages.slice(-200),
      page_errors: pageErrors,
      failed_requests: requests.slice(-50),
    };

    if (mode === 'screenshot' || mode === 'console') {
      // A very large page (pypi.org/simple is ~30k links) can exhaust the renderer's memory inside a
      // 768 MiB cgroup and take the target down mid-capture. That must not throw away the
      // diagnostics already gathered: report a structured failure with the real reason instead.
      try {
        const png = await page.screenshot({
          fullPage: process.env.SELF_FULL_PAGE === '1',
          type: 'png',
          timeout,
        });
        const path = join(outDir, `screenshot-${Date.now()}.png`);
        writeFileSync(path, png);
        result.screenshot = path;
        result.screenshot_bytes = png.length;
      } catch (error) {
        result.ok = false;
        result.error =
          `screenshot failed: ${error && error.message ? error.message : String(error)}` +
          ' (large pages may exceed the workspace memory limit; raise memory_mb or capture a ' +
          'narrower URL)';
      }
    }

    if (mode === 'html') {
      const html = await page.content();
      const path = join(outDir, `page-${Date.now()}.html`);
      writeFileSync(path, html);
      result.html = path;
      result.html_bytes = html.length;
    }

    if (mode === 'eval' && rest.length > 0) {
      const value = await page.evaluate(rest.join(' '));
      result.value = JSON.parse(JSON.stringify(value ?? null));
    }

    process.stdout.write(JSON.stringify(result) + '\n');
    await context.close();
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  process.stdout.write(JSON.stringify({ ok: false, error: String(error).slice(0, 800) }) + '\n');
  process.exit(0);
});
