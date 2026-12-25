// Checks how web/js/lib/miner.ts runs and ends RandomX workers, with fake
// workers that run no RandomX code.
//
// Run with: npm run test:miner

import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";

const result = await build({
  stdin: {
    contents: 'export { runWorkers, MinerError } from "@lib/miner";',
    resolveDir: process.cwd(),
  },
  bundle: true,
  format: "esm",
  write: false,
});
const { runWorkers, MinerError } = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString("base64")}`
);

const work = { blob: "00", seed: "00", difficulty: 1 };

// fakeSpawner hands out workers that only record what happens to them.
// failAt says which spawned worker, counting from zero, fails and how.
const fakeSpawner = (failAt, how) => {
  const workers = [];
  const spawner = {
    spawn() {
      if (workers.length === failAt && how === "spawn") {
        throw new Error("no more workers");
      }
      const worker = {
        terminated: false,
        onmessage: null,
        onerror: null,
        onmessageerror: null,
        postMessage() {
          if (workers.indexOf(worker) === failAt && how === "postMessage") {
            throw new DOMException("could not clone", "DataCloneError");
          }
        },
        terminate() {
          worker.terminated = true;
        },
      };
      workers.push(worker);
      return worker;
    },
    demote: () => false,
    dispose() {},
  };
  return { spawner, workers };
};

const within = (promise, ms) =>
  Promise.race([
    promise,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error(`still pending after ${ms} ms`)), ms),
    ),
  ]);

for (const how of ["spawn", "postMessage"]) {
  test(`a second worker whose ${how} throws ends every worker`, async () => {
    const { spawner, workers } = fakeSpawner(1, how);
    const mined = runWorkers(spawner, {
      work,
      threads: 3,
      signal: new AbortController().signal,
      onProgress() {},
    });

    // The first worker built the shared cache, so the others start now.
    try {
      workers[0].onmessage({ data: { type: "cache", cache: {} } });
    } catch {
      // A browser reports an exception from a message handler and moves on.
    }

    await assert.rejects(
      within(mined, 1000),
      (err) => err instanceof MinerError && err.kind === "failed",
    );
    for (const [i, worker] of workers.entries()) {
      assert.ok(worker.terminated, `worker ${i} is still running`);
    }
  });
}

test("a share ends every worker", async () => {
  const { spawner, workers } = fakeSpawner(-1, "");
  const mined = runWorkers(spawner, {
    work,
    threads: 2,
    signal: new AbortController().signal,
    onProgress() {},
  });
  workers[0].onmessage({ data: { type: "cache", cache: {} } });
  workers[1].onmessage({ data: { type: "found", nonce: "01", hash: "02" } });

  assert.deepEqual(await within(mined, 1000), { nonce: "01", hash: "02" });
  assert.ok(workers.every((w) => w.terminated));
});
