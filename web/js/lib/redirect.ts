import { j } from "@lib/xeact.mjs";

/** getRedirectUrl returns where a solved challenge sends the visitor. */
export const getRedirectUrl = (): string | null => {
  const publicUrl = j("anubis_public_url");
  if (publicUrl === null) {
    return "/";
  }
  if (publicUrl && window.location.href.startsWith(publicUrl)) {
    const urlParams = new URLSearchParams(window.location.search);
    return urlParams.get("redir");
  }
  return window.location.href;
};
