// Visits a monero challenge page in headless Chromium three times: declining,
// agreeing, and agreeing then pressing Stop. Prints what happened as JSON.
// browser_test.go runs this and checks the output.
//
// Usage: node browser.mjs <protected URL>
// CHROMIUM_PATH overrides the browser binary. BROWSER_CORES overrides
// navigator.hardwareConcurrency, to measure a given number of workers.

import { chromium } from "playwright";

const url = process.argv[2];
if (!url) {
  console.error("usage: node browser.mjs <protected URL>");
  process.exit(2);
}

const isRandomX = (u) => /randomx/i.test(u);
const MINING = /Hashes per second: ([0-9.]+)/;
const WORKERS = /mining with (\d+) workers/;
const cores = Number(process.env.BROWSER_CORES) || 0;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// waitFor polls cond until it holds, or throws after timeout.
const waitFor = async (what, cond, timeout = 60_000) => {
  const deadline = Date.now() + timeout;
  while (!cond()) {
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await sleep(25);
  }
};

const browser = await chromium.launch(
  process.env.CHROMIUM_PATH
    ? { executablePath: process.env.CHROMIUM_PATH }
    : {},
);

const visit = async (choice) => {
  const context = await browser.newContext();
  const page = await context.newPage();

  const requests = [];
  let passAt = 0;
  let passProof = "";
  context.on("request", (req) => {
    requests.push(req.url());
    if (req.url().includes("/api/pass-challenge")) {
      passAt = Date.now();
      passProof = new URL(req.url()).searchParams.get("proof");
    }
  });
  // Every worker the page starts, with when it started and stopped.
  const workerLog = [];
  page.on("worker", (worker) => {
    requests.push(worker.url());
    const entry = { startedAt: Date.now(), closedAt: 0 };
    workerLog.push(entry);
    worker.on("close", () => {
      entry.closedAt = Date.now();
    });
  });
  let workers = 0;
  page.on("console", (msg) => {
    const m = WORKERS.exec(msg.text());
    if (m) {
      workers = Number(m[1]);
    }
    console.error(`[${choice}] console.${msg.type()}: ${msg.text()}`);
  });
  page.on("pageerror", (err) =>
    console.error(`[${choice}] page error: ${err}`),
  );
  context.on("requestfailed", (req) =>
    console.error(
      `[${choice}] request failed: ${req.url()}: ${req.failure()?.errorText}`,
    ),
  );
  context.on("response", (resp) => {
    if (resp.status() >= 400) {
      console.error(`[${choice}] HTTP ${resp.status()}: ${resp.url()}`);
    }
  });

  const statuses = [];
  await page.exposeFunction("__reportStatus", (text) =>
    statuses.push({ at: Date.now(), text }),
  );
  if (cores) {
    await page.addInitScript((n) => {
      Object.defineProperty(navigator, "hardwareConcurrency", { get: () => n });
    }, cores);
  }
  await page.addInitScript(() => {
    document.addEventListener("DOMContentLoaded", () => {
      const el = document.getElementById("status");
      if (el) {
        new MutationObserver(() =>
          window.__reportStatus(el.textContent),
        ).observe(el, { childList: true, characterData: true, subtree: true });
      }
    });
  });

  await page.goto(url);
  await page.waitForSelector("#monero-agree:not([disabled])");

  const crossOriginIsolated = await page.evaluate(
    () => self.crossOriginIsolated,
  );
  const buttons = await page.evaluate(() =>
    ["monero-agree", "monero-decline"].map((id) => {
      const el = document.getElementById(id);
      const box = el.getBoundingClientRect();
      const style = getComputedStyle(el);
      return {
        name: el.textContent.trim(),
        width: box.width,
        height: box.height,
        fontWeight: style.fontWeight,
        background: style.backgroundColor,
      };
    }),
  );
  const randomxBeforeChoice = requests.filter(isRandomX);
  const seen = requests.length;

  // Choose with the keyboard, the way a visitor without a mouse would.
  const name = choice === "decline" ? "Use the standard check" : "Mine Monero";
  await page.getByRole("button", { name }).focus();
  const chosenAt = Date.now();
  const reachedSite = page.waitForResponse(
    async (resp) =>
      resp.url() === url &&
      resp.status() === 200 &&
      (await resp.text()).includes("protected content"),
    { timeout: 180_000 },
  );
  await page.keyboard.press("Enter");

  // For "stop", wait until every worker is hashing, then press Enter on the
  // Stop button, which the page focused when mining began.
  let stopAt = 0;
  let stopFocused = false;
  if (choice === "stop") {
    await waitFor("the first hash", () =>
      statuses.some((s) => MINING.test(s.text)),
    );
    await waitFor(
      "every worker to start",
      () => workers > 0 && workerLog.length >= workers,
    );
    stopFocused = await page.evaluate(
      () => document.activeElement?.id === "monero-stop",
    );
    stopAt = Date.now();
    await page.keyboard.press("Enter");
  }

  await reachedSite;
  await page.waitForLoadState("load");

  // Mining workers are the ones started after the choice and, for "stop",
  // before Stop. Closing before the pass-challenge request means the page
  // ended them, not the navigation away.
  const miners = workerLog.filter(
    (w) => w.startedAt >= chosenAt && (!stopAt || w.startedAt <= stopAt),
  );

  const mining = statuses.filter((s) => MINING.test(s.text));
  const last = mining[mining.length - 1];
  const result = {
    choice,
    crossOriginIsolated,
    randomxBeforeChoice,
    randomxAfterChoice: requests.slice(seen).filter(isRandomX),
    buttons,
    statusMessages: [
      ...new Set(
        statuses.filter((s) => !MINING.test(s.text)).map((s) => s.text),
      ),
    ],
    hashRate: last ? Number(MINING.exec(last.text)[1]) : 0,
    workers,
    minerWorkers: miners.length,
    minersClosedBeforePass:
      miners.length > 0 &&
      miners.every((w) => w.closedAt > 0 && w.closedAt <= passAt),
    stopFocused,
    passProof,
    setupMs: mining.length ? mining[0].at - chosenAt : 0,
    miningMs: last ? last.at - chosenAt : 0,
    finalURL: page.url(),
    body: await page.innerText("body"),
  };
  await context.close();
  return result;
};

const results = [];
try {
  for (const choice of ["decline", "agree", "stop"]) {
    results.push(await visit(choice));
  }
} finally {
  await browser.close();
}
process.stdout.write(JSON.stringify(results));
