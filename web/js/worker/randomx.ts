// RandomX worker for the monero challenge. The page only starts it after the
// visitor agrees to mine.

import { randomx_create_vm, randomx_init_cache } from "@randomx-web";
import { meetsDifficulty } from "@lib/miner";
import type { WorkerReply, WorkerStart } from "@lib/miner";

// The 4-byte nonce sits at this offset in a Monero hashing blob. The server
// filled in the upper two bytes; this worker searches the lower two.
const NONCE_OFFSET = 39;
const NONCE_RANGE = 1 << 16;

const hexToBytes = (hex: string): Uint8Array => {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
};

const bytesToHex = (bytes: Uint8Array): string =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

const reply = (msg: WorkerReply) => postMessage(msg);

addEventListener("message", ({ data }: MessageEvent<WorkerStart>) => {
  try {
    const { work, index, threads } = data;

    let cache;
    if (data.cache) {
      cache = data.cache as Parameters<typeof randomx_create_vm>[0];
    } else {
      const built = randomx_init_cache(hexToBytes(work.seed), {
        shared: data.share,
      });
      if (data.share) {
        reply({ type: "cache", cache: built.handle });
      }
      cache = built;
    }
    const vm = randomx_create_vm(cache);

    const input = hexToBytes(work.blob);
    let hashes = 0;
    for (let low = index; low < NONCE_RANGE; low += threads) {
      input[NONCE_OFFSET] = low & 0xff;
      input[NONCE_OFFSET + 1] = low >> 8;

      const hash = vm.calculate_hash(input);
      hashes++;
      if (meetsDifficulty(hash, work.difficulty)) {
        reply({
          type: "found",
          nonce: bytesToHex(input.subarray(NONCE_OFFSET, NONCE_OFFSET + 4)),
          hash: bytesToHex(hash),
        });
        return;
      }
      reply({ type: "progress", hashes });
    }
    reply({ type: "exhausted" });
  } catch (err) {
    // WebAssembly.Memory throws a RangeError when it can't get 256 MiB.
    reply({
      type: "error",
      kind: err instanceof RangeError ? "memory" : "failed",
      message: String(err),
    });
  }
});
