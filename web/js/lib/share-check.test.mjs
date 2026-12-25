// Checks how web/js/lib/share-check.ts asks the server about a mined share,
// with a fake fetch.
//
// Run with: npm run test:share-check

import assert from "node:assert/strict";
import { test } from "node:test";
import { build } from "esbuild";

const result = await build({
  stdin: {
    contents: 'export { checkShare } from "@lib/share-check";',
    resolveDir: process.cwd(),
  },
  bundle: true,
  format: "esm",
  write: false,
});
const { checkShare } = await import(
  `data:text/javascript;base64,${Buffer.from(result.outputFiles[0].text).toString("base64")}`
);

const form = { id: "challenge-id", nonce: "01020304", hash: "ab" };

// fakeFetch answers each call with the next of replies: a Response, an
// Error to throw, or "hang" to wait until the request is aborted.
const fakeFetch = (...replies) => {
  const calls = [];
  const fetch = (url, init) => {
    calls.push({ url, init });
    const reply = replies[calls.length - 1];
    if (reply === "hang") {
      return new Promise((_, reject) =>
        init.signal.addEventListener("abort", () =>
          reject(new DOMException("aborted", "AbortError")),
        ),
      );
    }
    if (reply instanceof Error) {
      return Promise.reject(reply);
    }
    return Promise.resolve(reply);
  };
  return { fetch, calls };
};

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });

const opts = (fetch) => ({ timeoutMs: 50, attempts: 2, fetch });

test("posts the share as a form and returns the result", async () => {
  for (const want of ["success", "rejected", "unavailable"]) {
    const f = fakeFetch(json({ result: want }));
    assert.equal(await checkShare("/check", form, opts(f.fetch)), want);
    assert.equal(f.calls.length, 1);
    const { url, init } = f.calls[0];
    assert.equal(url, "/check");
    assert.equal(init.method, "POST");
    assert.deepEqual(Object.fromEntries(init.body), form);
  }
});

test("a lost reply is asked for again", async () => {
  const f = fakeFetch(
    new TypeError("Failed to fetch"),
    json({ result: "success" }),
  );
  assert.equal(await checkShare("/check", form, opts(f.fetch)), "success");
  assert.equal(f.calls.length, 2);
});

test("a reply that takes too long is asked for again", async () => {
  const f = fakeFetch("hang", json({ result: "success" }));
  assert.equal(await checkShare("/check", form, opts(f.fetch)), "success");
  assert.equal(f.calls.length, 2);
});

test("no reply at all means unavailable", async () => {
  const f = fakeFetch("hang", new TypeError("Failed to fetch"), "hang");
  assert.equal(await checkShare("/check", form, opts(f.fetch)), "unavailable");
  assert.equal(f.calls.length, 2);
});

test("an error answer or an unreadable one means unavailable, at once", async () => {
  for (const reply of [
    json({ result: "success" }, 503),
    new Response("too large", { status: 413 }),
    new Response("<html>not json</html>", { status: 200 }),
    json(null),
    json({ result: "trust-me" }),
  ]) {
    const f = fakeFetch(reply, json({ result: "success" }));
    assert.equal(
      await checkShare("/check", form, opts(f.fetch)),
      "unavailable",
    );
    assert.equal(f.calls.length, 1);
  }
});
