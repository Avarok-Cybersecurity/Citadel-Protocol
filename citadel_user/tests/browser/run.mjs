// Runs a wasm-bindgen test artifact in real browsers: Chromium and WebKit, which keep files
// differently, and neither of which wasm-pack can drive on every machine that has the other.
//
// Usage: run.mjs <test artifact (.wasm)> <engine>...
//   PLAYWRIGHT_FROM: the package.json whose node_modules hold Playwright.
//   TEST_PORT: where the runner serves the tests (loopback).
//   QUOTA_BYTES: optional; all the storage the tests are given, in a browser that can be told.
import { spawn } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const [artifact, ...engines] = process.argv.slice(2);
const { PLAYWRIGHT_FROM: from, TEST_PORT: port, QUOTA_BYTES: quota } = process.env;
if (!artifact || engines.length === 0 || !from || !port) {
  console.error('usage: PLAYWRIGHT_FROM=<package.json> TEST_PORT=<port> run.mjs <artifact> <engine>...');
  process.exit(2);
}
const playwright = createRequire(from)('playwright');
const RESULT = /test result: (\w+)\. (\d+) passed; (\d+) failed/;
const LIMIT_MS = 300_000; // a bound on a hung browser, not on the tests

const origin = `http://127.0.0.1:${port}`;
const runner = spawn('wasm-bindgen-test-runner', [artifact], {
  env: { ...process.env, NO_HEADLESS: '1', WASM_BINDGEN_TEST_ADDRESS: `127.0.0.1:${port}` },
  stdio: 'inherit',
});
const ended = new Promise((_, reject) => {
  runner.once('error', reject);
  runner.once('exit', (code) => reject(new Error(`the test runner ended first (${code})`)));
});
ended.catch(() => {});

const answers = () => fetch(origin).then((r) => r.ok, () => false);
async function serving() {
  for (let i = 0; i < 120; i += 1) {
    if (await answers()) return;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`nothing answers at ${origin}`);
}

/** Gives the page's origin `QUOTA_BYTES` in all, where the browser can be told: Chromium, by CDP. */
async function limitStorage(browser, page, engine) {
  if (quota === undefined || engine !== 'chromium') return;
  const cdp = await browser.newCDPSession(page);
  await cdp.send('Storage.overrideQuotaForOrigin', { origin, quotaSize: Number(quota) });
}

async function run(engine) {
  // A profile on disk: WebKit has no Origin Private File System in a private window, which is
  // what Playwright's usual context is.
  const profile = await mkdtemp(join(tmpdir(), 'browser-store-'));
  const browser = await playwright[engine].launchPersistentContext(profile);
  try {
    const page = await browser.newPage();
    page.on('pageerror', (err) => console.error(`[${engine}] ${err}`));
    // Before the page stores anything: the browser keeps the room it worked out for a while.
    await limitStorage(browser, page, engine);
    await page.goto(origin);
    const done = await page
      .waitForFunction(() => /test result:/.test(document.body.innerText), null, { timeout: LIMIT_MS })
      .then(() => true, () => false);
    const text = await page.evaluate(() => document.body.innerText);
    console.log(`=== ${engine}\n${text}`);
    const [, verdict, passed] = RESULT.exec(text) ?? [];
    // No test at all is not a pass.
    return done && verdict === 'ok' && Number(passed) > 0;
  } finally {
    await browser.close();
    await rm(profile, { recursive: true, force: true });
  }
}

let failed = [];
try {
  if (await answers()) throw new Error(`${origin} is already taken`);
  await Promise.race([serving(), ended]);
  for (const engine of engines) if (!(await run(engine))) failed.push(engine);
} finally {
  runner.kill();
}
if (failed.length > 0) {
  console.error(`failed in: ${failed.join(', ')}`);
  process.exit(1);
}
