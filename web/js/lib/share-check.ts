/** What the server's share check found. */
export type ShareCheckResult = "success" | "rejected" | "unavailable";

export interface ShareCheckOptions {
  /** How long one attempt may take, in milliseconds. */
  timeoutMs: number;
  /** How many times to ask when no reply arrives. */
  attempts: number;
  /** Replaces the global fetch, for tests. */
  fetch?: typeof fetch;
}

const results: ShareCheckResult[] = ["success", "rejected", "unavailable"];

/**
 * checkShare sends a mined share to the server's share check and returns
 * what it found. When no reply arrives in time, or the connection fails, it
 * asks again: the server stores each challenge's result, so asking again
 * returns it without checking twice. Any other failure counts as
 * unavailable, and the page runs the standard check.
 */
export const checkShare = async (
  url: string,
  form: Record<string, string>,
  opts: ShareCheckOptions,
): Promise<ShareCheckResult> => {
  const send = opts.fetch ?? ((input, init) => fetch(input, init));
  for (let attempt = 0; attempt < opts.attempts; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs);
    try {
      const resp = await send(url, {
        method: "POST",
        body: new URLSearchParams(form),
        credentials: "same-origin",
        signal: controller.signal,
      });
      if (!resp.ok) {
        return "unavailable";
      }
      const result = (await resp.json())?.result;
      return results.includes(result) ? result : "unavailable";
    } catch (err) {
      if (err instanceof SyntaxError) {
        return "unavailable";
      }
      // No reply: ask again.
    } finally {
      clearTimeout(timer);
    }
  }
  return "unavailable";
};
