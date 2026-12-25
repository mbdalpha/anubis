// Checks that the browser build of randomx.js, which web/js/worker/randomx.ts
// bundles, agrees with go-randomx on the server.
//
// Run with: npm run test:randomx

import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";
import { build } from "esbuild";

// The package's exports map only names its Node builds, so find the browser
// build next to them.
const require = createRequire(import.meta.url);
const webBuild = join(
  dirname(require.resolve("randomx.js")),
  "..",
  "web",
  "index.js",
);
const { randomx_create_vm, randomx_init_cache } = await import(
  pathToFileURL(webBuild).href
);

const fromHex = (hex) => Uint8Array.from(Buffer.from(hex, "hex"));

test("reference vector from tevador/RandomX", () => {
  const vm = randomx_create_vm(randomx_init_cache("test key 000"));
  assert.equal(
    vm.calculate_hex_hash("This is a test"),
    "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
  );
});

// The same mainnet P2Pool share that lib/challenge/monero/verify_test.go
// checks against go-randomx.
test("mainnet share hashes the same as on the server", () => {
  const vm = randomx_create_vm(
    randomx_init_cache(
      fromHex(
        "bf513dbe52c22b09e65edae222ec902d6adb75585a0141b81a165f0fb0c9c0bc",
      ),
    ),
  );
  const hash = vm.calculate_hash(
    fromHex(
      "1010d5d0aeb80634970333ba5b798d783d5fb50e0d3e01ab84762c287edf1d08a2a390768e5fdd98070175a0e311f131598a2b7451f270e6c530f4aa26b8cbc5beea6ed97377f74b12cf1123",
    ),
  );
  assert.equal(
    Buffer.from(hash).toString("hex"),
    "811164b01ae9b50187db2b220df874d677c670f1b2463681c75a431a01000000",
  );
});

test("meetsDifficulty matches the server's rule", async () => {
  const result = await build({
    stdin: {
      contents: 'export { meetsDifficulty } from "@lib/miner";',
      resolveDir: process.cwd(),
    },
    bundle: true,
    format: "esm",
    write: false,
  });
  const { meetsDifficulty } = await import(
    `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString("base64")}`
  );

  const tail = (...bytes) => {
    const hash = new Uint8Array(32);
    hash.set(bytes, 24);
    return hash;
  };
  const share = fromHex(
    "811164b01ae9b50187db2b220df874d677c670f1b2463681c75a431a01000000",
  );

  for (const [name, hash, n, want] of [
    [
      "zero difficulty takes anything",
      tail(255, 255, 255, 255, 255, 255, 255, 255),
      0,
      true,
    ],
    [
      "top bit set fails difficulty 1",
      tail(0, 0, 0, 0, 0, 0, 0, 0x80),
      1,
      false,
    ],
    [
      "top bit clear meets difficulty 1",
      tail(255, 255, 255, 255, 255, 255, 255, 0x7f),
      1,
      true,
    ],
    [
      "top byte zero meets difficulty 8",
      tail(255, 255, 255, 255, 255, 255, 255, 0),
      8,
      true,
    ],
    [
      "top byte zero fails difficulty 9",
      tail(255, 255, 255, 255, 255, 255, 0x80, 0),
      9,
      false,
    ],
    ["difficulty 64 needs an all-zero tail", tail(1), 64, false],
    ["mainnet share meets 31", share, 31, true],
    ["mainnet share fails 32", share, 32, false],
  ]) {
    assert.equal(meetsDifficulty(hash, n), want, name);
  }
});
