// Visits a monero challenge page in headless Chromium once, as the named
// visitor, and prints what happened as JSON. browser_test.go runs this once
// per visitor and checks the output.
//
// Usage: node browser.mjs <protected URL> <visitor> [<embedding page URL>]
//
// Visitors:
//   decline      presses "Use the standard check"
//   agree        presses "Mine Monero" and waits
//   stop         agrees, then presses Stop once every worker hashes
//   close        agrees, then closes the page once every worker hashes
//   unavailable  agrees and waits; the server can't check the share
//   lost         agrees and waits; the server checks the share, but its
//                first reply never reaches the page
//   framed       opens the embedding page, which frames the protected URL
//   stale        agrees on a page that was open for 31 minutes, then declines
//                on the fresh page that replaces it
//
// CHROMIUM_PATH overrides the browser binary. BROWSER_CORES overrides
// navigator.hardwareConcurrency, to measure a given number of workers.

import { chromium } from "playwright";

const [url, visitor, embedURL] = process.argv.slice(2);
if (!url || !visitor) {
  console.error(
    "usage: node browser.mjs <protected URL> <visitor> [<embedding page URL>]",
  );
  process.exit(2);
}

const isRandomXURL = (u) => /randomx/i.test(u);
// Strings from randomx.js's own code, not its license banner: an error message
// and the start of the WebAssembly module it embeds.
const RANDOMX_CODE = [
  "randomx.js requires these baseline features",
  "AGFzbQEAAAABMAhgAn9/AX9gAn9/AGADf39/AX9g",
];
const MINING = /Hashes per second: ([0-9.]+)/;
const WORKERS = /mining with (\d+) workers/;
const EXTENSION_DELAY = 1500;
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

const log = (msg) => console.error(`[${visitor}] ${msg}`);

const visit = async () => {
  const context = await browser.newContext();
  const page = await context.newPage();

  const requests = [];
  const passes = [];
  const checks = [];
  let lostChecks = 0;
  const scriptsWithRandomX = [];
  const unreadBodies = [];
  const bodies = [];
  context.on("request", (req) => {
    requests.push(req.url());
    if (req.url().includes("/api/monero/check-share")) {
      checks.push({ at: Date.now() });
    }
    if (req.url().includes("/api/pass-challenge")) {
      passes.push({
        at: Date.now(),
        proof: new URL(req.url()).searchParams.get("proof"),
        kind: req.resourceType(),
      });
    }
  });
  context.on("response", (resp) => {
    if (resp.status() >= 400) {
      log(`HTTP ${resp.status()}: ${resp.url()}`);
    }
    // Reading a body can stall for good, so each read gets a few seconds.
    const read = resp.body().then((body) => {
      const text = body.toString("latin1");
      if (RANDOMX_CODE.some((s) => text.includes(s))) {
        scriptsWithRandomX.push(resp.url());
      }
    });
    bodies.push(
      Promise.race([
        read,
        sleep(5_000).then(() => Promise.reject(new Error("timed out"))),
      ]).catch(() => {
        // Redirects and bodies of pages that navigated away have no body.
        if (resp.status() < 300 || resp.status() >= 400) {
          unreadBodies.push(resp.url());
        }
      }),
    );
  });
  context.on("requestfailed", (req) => {
    if (req.url().includes("/api/monero/check-share")) {
      lostChecks++;
    }
    log(`request failed: ${req.url()}: ${req.failure()?.errorText}`);
  });

  if (visitor === "lost") {
    // The server gets the first share check and answers it, and the answer
    // is dropped on the way back.
    let lost = false;
    await context.route("**/api/monero/check-share", async (route) => {
      if (lost) {
        await route.continue();
        return;
      }
      lost = true;
      const resp = await route.fetch();
      log(
        `dropped the share check's reply: HTTP ${resp.status()} ${await resp.text()}`,
      );
      await route.abort("connectionreset");
    });
  }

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
    log(`console.${msg.type()}: ${msg.text()}`);
  });
  page.on("pageerror", (err) => log(`page error: ${err}`));

  // Navigations of the top-level page, to tell a reload from a fetch.
  const navigations = [];
  page.on("framenavigated", (frame) => {
    if (frame === page.mainFrame()) {
      navigations.push({ at: Date.now(), url: frame.url() });
    }
  });

  const statuses = [];
  const extension = { waitedAt: 0, doneAt: 0 };
  await page.exposeFunction("__reportStatus", (text) =>
    statuses.push({ at: Date.now(), text }),
  );
  await page.exposeFunction("__reportExtension", (what) => {
    extension[what] = Date.now();
  });
  if (cores) {
    await page.addInitScript((n) => {
      Object.defineProperty(navigator, "hardwareConcurrency", { get: () => n });
    }, cores);
  }
  await page.addInitScript((delay) => {
    // A challenge extension that takes a while. The page must wait for it
    // before it sends any proof. The probe starts its clock when the page
    // first looks for extensions.
    let pending = null;
    Object.defineProperty(window, "__anubisExtensions", {
      configurable: true,
      get() {
        if (pending === null) {
          window.__reportExtension("waitedAt");
          pending = [
            new Promise((resolve) =>
              setTimeout(() => {
                window.__reportExtension("doneAt");
                resolve();
              }, delay),
            ),
          ];
        }
        return pending;
      },
      set(v) {
        pending = v;
      },
    });
    document.addEventListener("DOMContentLoaded", () => {
      const el = document.getElementById("status");
      if (el) {
        new MutationObserver(() =>
          window.__reportStatus(el.textContent),
        ).observe(el, { childList: true, characterData: true, subtree: true });
      }
    });
  }, EXTENSION_DELAY);

  const reachedSite = page.waitForResponse(
    async (resp) =>
      resp.url() === url &&
      resp.status() === 200 &&
      (await resp.text()).includes("protected content"),
    { timeout: 180_000 },
  );
  // The close visitor never gets there.
  reachedSite.catch(() => {});

  const result = { visitor };

  if (visitor === "framed") {
    await page.goto(embedURL);
    await reachedSite;
    const frame = page.frames().find((f) => f !== page.mainFrame());
    await frame.waitForLoadState("load");
    result.frameBody = await frame.innerText("body");
  } else {
    await page.goto(url);
    await page.waitForSelector("#monero-agree:not([disabled])");

    result.crossOriginIsolated = await page.evaluate(
      () => self.crossOriginIsolated,
    );
    result.buttons = await page.evaluate(() =>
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

    if (visitor === "stale") {
      const challengeID = () =>
        page.evaluate(
          () =>
            JSON.parse(document.getElementById("anubis_challenge").textContent)
              .challenge.id,
        );
      const before = await challengeID();
      await page.evaluate(() => {
        const now = Date.now;
        Date.now = () => now() + 31 * 60_000;
      });
      const replaced = page.waitForEvent("framenavigated", { timeout: 15_000 });
      await page.getByRole("button", { name: "Mine Monero" }).click();
      await replaced;
      await page.waitForSelector("#monero-agree:not([disabled])");
      result.freshChallenge = (await challengeID()) !== before;
    }

    result.randomxBeforeChoice = requests.filter(isRandomXURL);
    const seen = requests.length;

    // Choose with the keyboard, the way a visitor without a mouse would.
    const name =
      visitor === "decline" || visitor === "stale"
        ? "Use the standard check"
        : "Mine Monero";
    await page.getByRole("button", { name }).focus();
    const chosenAt = Date.now();
    await page.keyboard.press("Enter");

    // For stop and close, wait until every worker hashes.
    if (visitor === "stop" || visitor === "close") {
      await waitFor("the first hash", () =>
        statuses.some((s) => MINING.test(s.text)),
      );
      await waitFor(
        "every worker to start",
        () => workers > 0 && workerLog.length >= workers,
      );
    }

    let stopAt = 0;
    if (visitor === "stop") {
      result.stopFocused = await page.evaluate(
        () => document.activeElement?.id === "monero-stop",
      );
      stopAt = Date.now();
      await page.keyboard.press("Enter");
    }

    if (visitor === "close") {
      const closedAt = Date.now();
      await page.close();
      await waitFor(
        "every worker to end",
        () => workerLog.every((w) => w.closedAt > 0),
        10_000,
      ).catch(() => {});
      result.minerWorkers = workerLog.length;
      result.workersRunningAfterClose = workerLog.filter(
        (w) => w.closedAt === 0,
      ).length;
      result.workersEndedMs = Math.max(
        0,
        ...workerLog.map((w) => w.closedAt - closedAt),
      );
    } else {
      await reachedSite;
      await page.waitForLoadState("load");
      result.body = await page.innerText("body");
    }

    // Mining workers are the ones started after the choice and, for stop,
    // before Stop. Ending before the first pass-challenge request means the
    // page ended them, not the navigation away.
    const miners = workerLog.filter(
      (w) => w.startedAt >= chosenAt && (!stopAt || w.startedAt <= stopAt),
    );
    const firstPass = passes[0]?.at ?? Infinity;
    result.minerWorkers ??= miners.length;
    result.minersClosedBeforePass =
      miners.length > 0 &&
      miners.every((w) => w.closedAt > 0 && w.closedAt <= firstPass);
    result.randomxAfterChoice = requests.slice(seen).filter(isRandomXURL);

    const mining = statuses.filter((s) => MINING.test(s.text));
    const last = mining[mining.length - 1];
    result.hashRate = last ? Number(MINING.exec(last.text)[1]) : 0;
    result.setupMs = mining.length ? mining[0].at - chosenAt : 0;
    result.miningMs = last ? last.at - chosenAt : 0;
    result.workers = workers;
    // Top-level navigations after the choice and before the last proof.
    const lastPass = passes[passes.length - 1]?.at ?? 0;
    result.navigationsWhileChecking = navigations.filter(
      (n) => n.at > chosenAt && n.at < lastPass,
    ).length;
  }

  await Promise.all(bodies);
  result.passes = passes.map(({ proof, kind }) => ({ proof, kind }));
  result.checks = checks.length;
  result.lostChecks = lostChecks;
  result.statusMessages = [
    ...new Set(statuses.filter((s) => !MINING.test(s.text)).map((s) => s.text)),
  ];
  result.randomxURLs = requests.filter(isRandomXURL);
  result.scriptsWithRandomX = scriptsWithRandomX;
  result.unreadBodies = unreadBodies;
  result.extensionWaited = extension.waitedAt > 0;
  result.passedBeforeExtension =
    passes.length > 0 &&
    extension.doneAt > 0 &&
    passes[0].at < extension.doneAt;
  result.passedWithoutExtension = passes.length > 0 && extension.doneAt === 0;
  result.finalURL = page.isClosed() ? "" : page.url();

  await context.close();
  return result;
};

let code = 0;
try {
  process.stdout.write(JSON.stringify(await visit()));
} catch (err) {
  console.error(err);
  code = 1;
}
// Closing Chromium has hung here once the visit was over. The result is
// already out, so don't wait for it long.
await Promise.race([browser.close(), sleep(10_000)]);
process.exit(code);
