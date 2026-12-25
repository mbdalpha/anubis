// Runs the RandomX workers for the monero challenge. Nothing here loads or
// runs RandomX code itself: the worker script is only fetched when mine() is
// called, which happens after the visitor agrees to mine.

import {
  WorkerSpawner,
  createWorkerSpawner,
  getHardwareConcurrency,
} from "@lib/worker";

/** The work the server assigned to this visitor. */
export interface MiningWork {
  // Hashing blob with the visitor's slot in the nonce's upper bytes.
  blob: string;
  seed: string;
  difficulty: number;
}

export interface Share {
  nonce: string;
  hash: string;
}

/** What the page sends a RandomX worker to start it. */
export interface WorkerStart {
  work: MiningWork;
  index: number;
  threads: number;
  // Build the cache in shared memory and post its handle back.
  share: boolean;
  // A cache another worker built, to use instead of building one.
  cache?: unknown;
}

export type WorkerReply =
  | { type: "cache"; cache: unknown }
  | { type: "progress"; hashes: number }
  | { type: "found"; nonce: string; hash: string }
  | { type: "exhausted" }
  | { type: "error"; kind: MinerErrorKind; message: string };

export type MinerErrorKind = "memory" | "failed";

/**
 * meetsDifficulty reports whether a hash is worth 2^n expected hashes: the top
 * n bits of its last eight bytes, read as a little-endian integer, are zero.
 * lib/challenge/monero checks the same thing.
 */
export const meetsDifficulty = (hash: Uint8Array, n: number): boolean => {
  let i = 31;
  for (; n >= 8; n -= 8, i--) {
    if (hash[i] !== 0) {
      return false;
    }
  }
  return n <= 0 || hash[i] >> (8 - n) === 0;
};

export class MinerError extends Error {
  constructor(
    readonly kind: MinerErrorKind,
    message: string,
  ) {
    super(message);
  }
}

/**
 * minerThreads is how many workers mine at once: half the cores, at most four,
 * and only one unless the page is cross-origin isolated, because workers can
 * share the 256 MiB cache only then.
 */
export const minerThreads = (): number =>
  self.crossOriginIsolated
    ? Math.max(1, Math.min(4, Math.floor(getHardwareConcurrency() / 2)))
    : 1;

export interface MineOptions {
  workerURL: string;
  work: MiningWork;
  threads: number;
  signal: AbortSignal;
  onProgress: (hashes: number) => void;
}

/**
 * mine resolves with the first share any worker finds. Every worker is
 * terminated when it settles: on a share, an error, or an abort.
 *
 * The worker script is fetched once and started from a Blob URL. Besides
 * sparing the server a fetch per thread, a Blob worker inherits the page's
 * cross-origin isolation, which sharing the cache needs. Chrome blocks a
 * worker loaded from its own URL under the page's Cross-Origin-Embedder-Policy
 * unless that response repeats the header.
 */
export const mine = async (options: MineOptions): Promise<Share> => {
  const spawner = await createWorkerSpawner(options.workerURL, options.signal);
  try {
    return await runWorkers(spawner, options);
  } finally {
    spawner.dispose();
  }
};

export const runWorkers = (
  spawner: WorkerSpawner,
  { work, threads, signal, onProgress }: MineOptions,
): Promise<Share> =>
  new Promise((resolve, reject) => {
    const workers: Worker[] = [];
    const hashes: number[] = new Array(threads).fill(0);
    let exhausted = 0;
    let settled = false;

    const settle = (fn: () => void) => {
      if (settled) {
        return;
      }
      settled = true;
      workers.forEach((w) => w.terminate());
      signal.removeEventListener("abort", onAbort);
      fn();
    };

    const onAbort = () =>
      settle(() => reject(new DOMException("Aborted", "AbortError")));

    const fail = (kind: MinerErrorKind, message: string) =>
      settle(() => reject(new MinerError(kind, message)));

    const spawnWorker = (index: number, cache?: unknown) => {
      const worker = spawner.spawn();
      workers.push(worker);

      worker.onmessage = ({ data }: MessageEvent<WorkerReply>) => {
        switch (data.type) {
          case "cache":
            for (let i = 1; i < threads; i++) {
              start(i, data.cache);
            }
            break;
          case "progress":
            hashes[index] = data.hashes;
            onProgress(hashes.reduce((a, b) => a + b, 0));
            break;
          case "found":
            settle(() => resolve({ nonce: data.nonce, hash: data.hash }));
            break;
          case "exhausted":
            if (++exhausted === threads) {
              fail("failed", "every nonce in this range was tried");
            }
            break;
          case "error":
            fail(data.kind, data.message);
            break;
        }
      };
      worker.onerror = (event) => {
        event.preventDefault();
        fail("failed", event.message || "the miner could not start");
      };
      worker.onmessageerror = () => fail("failed", "unreadable worker message");

      const message: WorkerStart = {
        work,
        index,
        threads,
        share: index === 0 && threads > 1,
        cache,
      };
      worker.postMessage(message);
    };

    // Starting a worker can throw, for instance when the browser is out of
    // memory. That ends every worker, as a worker's own error does.
    const start = (index: number, cache?: unknown) => {
      if (settled) {
        return;
      }
      try {
        spawnWorker(index, cache);
      } catch (err) {
        fail("failed", `a worker could not start: ${err}`);
      }
    };

    if (signal.aborted) {
      onAbort();
      return;
    }
    signal.addEventListener("abort", onAbort);
    start(0);
  });
