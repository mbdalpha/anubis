// Challenge page for the monero method. The visitor chooses between mining
// Monero for the site owner and the standard SHA-256 check. Nothing
// RandomX-related is fetched or run until the visitor presses agree.

import fast from "./algorithms/fast";
import { waitForExtensions } from "@lib/extensions";
import { getRedirectUrl } from "@lib/redirect";
import { g, j, u } from "@lib/xeact.mjs";
import { MinerError, MiningWork, Share, mine, minerThreads } from "@lib/miner";
import { checkShare } from "@lib/share-check";

declare global {
  interface Window {
    __anubisBooted?: boolean;
  }
}

interface PageData {
  mining: MiningWork | null;
  sha256Difficulty: number;
  strings: Record<string, string>;
}

type Choice = "mine" | "standard";

// The server forgets a challenge 30 minutes after it issued it. A visitor who
// chooses late gets a fresh page that asks again, and a proof that took too
// long is given up for a fresh challenge.
const CHOICE_LIMIT_MS = 20 * 60_000;
const PROOF_LIMIT_MS = 29 * 60_000;

const alreadyBooted = window.__anubisBooted === true;
window.__anubisBooted = true;

const byID = <T extends HTMLElement>(id: string): T => g(id) as T;

(async () => {
  if (alreadyBooted) {
    return;
  }

  const loadedAt = Date.now();
  const olderThan = (ms: number): boolean => Date.now() - loadedAt > ms;

  const data = j("anubis_monero") as PageData;
  const { challenge } = j("anubis_challenge");
  const basePrefix: string = j("anubis_base_prefix");
  const version: string = j("anubis_version");
  const t = (key: string): string => data.strings[key] || key;

  const status = byID<HTMLParagraphElement>("status");
  const progress = byID<HTMLDivElement>("progress");
  const bar = progress.firstElementChild as HTMLDivElement;
  const stop = byID<HTMLButtonElement>("monero-stop");

  const setProgress = (percent: number) => {
    progress.setAttribute("aria-valuenow", `${Math.round(percent)}`);
    bar.style.width = `${percent}%`;
  };

  // Probability that a solution would have shown up by now, eased so the bar
  // moves early, like the standard challenge's bar.
  const showProgress = (tries: number, likelihood: number) => {
    const notYet = Math.pow(1 - likelihood, tries);
    setProgress((1 - notYet * notYet) * 100);
  };

  const passURL = (params: Record<string, string>) =>
    u(`${basePrefix}/.within.website/x/cmd/anubis/api/pass-challenge`, {
      id: challenge.id,
      redir: getRedirectUrl() ?? "/",
      ...params,
    });

  // The share goes to the share check with fetch, so the page is still here
  // whatever the answer. Checking spends nothing. Only a share the server
  // found good passes the challenge, with a navigation like every other
  // proof. Otherwise the challenge stays open, and the returned notice says
  // why the standard check runs instead.
  const passWithShare = async (
    share: Record<string, string>,
  ): Promise<string | null> => {
    if (olderThan(PROOF_LIMIT_MS)) {
      window.location.reload();
      return null;
    }
    const result = await checkShare(
      `${basePrefix}/.within.website/x/cmd/anubis/api/monero/check-share`,
      { id: challenge.id, ...share },
      // The server waits up to ten seconds for a free hashing slot.
      { timeoutMs: 15_000, attempts: 2 },
    );
    if (result !== "success") {
      return result === "rejected"
        ? t("monero_rejected")
        : t("monero_unavailable");
    }
    await waitForExtensions();
    window.location.replace(passURL({ proof: "share" }));
    return null;
  };

  const runStandardCheck = async (notice: string | null) => {
    status.textContent = [notice, t("monero_standard_check")]
      .filter(Boolean)
      .join(" ");
    progress.style.display = "inline-block";
    setProgress(0);

    const t0 = Date.now();
    const likelihood = Math.pow(16, -data.sha256Difficulty);
    try {
      const { hash, nonce } = await fast(
        { basePrefix, version, algorithm: "fast" },
        challenge.randomData,
        data.sha256Difficulty,
        null,
        (tries) => showProgress(Number(tries), likelihood),
      );
      const elapsedTime = `${Date.now() - t0}`;
      await waitForExtensions();
      if (olderThan(PROOF_LIMIT_MS)) {
        window.location.reload();
        return;
      }
      window.location.replace(
        passURL({
          proof: "sha256",
          response: hash,
          nonce: `${nonce}`,
          elapsedTime,
        }),
      );
    } catch (err) {
      status.textContent = `${t("js_calculation_error_msg")} ${err}`;
    }
  };

  // A page that frames this one could hide the disclosure and trick a click,
  // so a framed page never offers mining.
  const framed = window.top !== window.self;
  if (data.mining === null || framed) {
    await runStandardCheck(null);
    return;
  }
  const work = data.mining;

  const consent = byID<HTMLElement>("monero-consent");
  const agree = byID<HTMLButtonElement>("monero-agree");
  const decline = byID<HTMLButtonElement>("monero-decline");

  // Refresh an old page when the visitor comes back to it, before they choose.
  const refreshIfOld = () => {
    if (!document.hidden && olderThan(CHOICE_LIMIT_MS)) {
      window.location.reload();
    }
  };
  document.addEventListener("visibilitychange", refreshIfOld);

  const choice = await new Promise<Choice>((resolve) => {
    agree.onclick = () => resolve("mine");
    decline.onclick = () => resolve("standard");
    consent.hidden = false;
    agree.disabled = false;
    decline.disabled = false;
  });

  document.removeEventListener("visibilitychange", refreshIfOld);
  if (olderThan(CHOICE_LIMIT_MS)) {
    window.location.reload();
    return;
  }

  // The pressed button is about to disappear; move focus to where the page
  // reports what happens next.
  consent.hidden = true;
  if (choice === "standard") {
    status.focus();
    await runStandardCheck(null);
    return;
  }

  const controller = new AbortController();
  stop.onclick = () => controller.abort();
  stop.hidden = false;
  stop.focus();
  window.addEventListener("pagehide", () => controller.abort());

  status.textContent = t("monero_preparing");
  progress.style.display = "inline-block";
  setProgress(0);

  const threads = minerThreads();
  console.debug(`anubis: mining with ${threads} workers`);
  const t0 = Date.now();
  const likelihood = Math.pow(2, -work.difficulty);
  // The rate leaves out building the cache, which happens once.
  let firstReport = 0;
  let firstHashes = 0;
  let share: Share;
  try {
    share = await mine({
      workerURL: `${basePrefix}/.within.website/x/cmd/anubis/static/js/worker/randomx.mjs?cacheBuster=${version}`,
      work,
      threads,
      signal: controller.signal,
      onProgress: (hashes) => {
        const now = Date.now();
        if (firstReport === 0) {
          firstReport = now;
          firstHashes = hashes;
        }
        const seconds = (now - firstReport) / 1000;
        const rate = seconds > 0 ? (hashes - firstHashes) / seconds : 0;
        status.textContent = `${t("monero_mining")} ${rate.toFixed(1)}`;
        showProgress(hashes, likelihood);
      },
    });
  } catch (err) {
    stop.hidden = true;
    status.focus();
    let notice = t("monero_failed");
    if (controller.signal.aborted) {
      notice = t("monero_stopped");
    } else if (err instanceof MinerError && err.kind === "memory") {
      notice = t("monero_out_of_memory");
    }
    console.warn("anubis: mining stopped", err);
    await runStandardCheck(notice);
    return;
  }

  stop.hidden = true;
  const notice = await passWithShare({
    nonce: share.nonce,
    hash: share.hash,
    elapsedTime: `${Date.now() - t0}`,
  });
  if (notice !== null) {
    status.focus();
    await runStandardCheck(notice);
  }
})();
