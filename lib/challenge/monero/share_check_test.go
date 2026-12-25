package monero_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TecharoHQ/anubis/lib"
	"github.com/TecharoHQ/anubis/lib/challenge/monero"
)

// When the server can't check a mined share, the visitor's challenge stays
// open, so the page can pass it with the standard check without reloading.
func TestShareCheckUnavailable(t *testing.T) {
	site, _ := startSite(t, twoRules, 1, "/cheap/page", lib.Options{})
	v := newVisitor(t, site)
	page := v.challenge("/cheap/page", nil)
	share := v.share(page)
	share.Set("format", "json")

	release := monero.HoldVerifier(t)
	resp, body := v.pass(page, "/cheap/page", share)
	release()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("got status %d, want %d:\n%s", resp.StatusCode, http.StatusServiceUnavailable, body)
	}
	if hasAuthCookie(resp) {
		t.Error("an unchecked share got an auth cookie")
	}

	resp, body = v.pass(page, "/cheap/page", v.sha256(page))
	if resp.StatusCode != http.StatusFound || !hasAuthCookie(resp) {
		t.Fatalf("the standard check on the same challenge failed with status %d:\n%s", resp.StatusCode, body)
	}

	t.Run("a forged share is still rejected", func(t *testing.T) {
		v := newVisitor(t, site)
		page := v.challenge("/cheap/page", nil)
		forged := v.share(page)
		forged.Set("hash", strings.Repeat("ab", 24)+strings.Repeat("00", 8))
		forged.Set("format", "json")

		resp, body := v.pass(page, "/cheap/page", forged)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("got status %d, want %d:\n%s", resp.StatusCode, http.StatusForbidden, body)
		}
	})
}

// The page sends shares with fetch, which can't read a redirect, so the
// server answers with the target as JSON. The target keeps the referer
// attribution that the redirect would carry.
func TestShareJSONResponse(t *testing.T) {
	site, _ := startSite(t, twoRules, 1, "/cheap/page", lib.Options{PreserveRefererQueryParam: true})
	v := newVisitor(t, site)
	page := v.challenge("/cheap/page", http.Header{"Referer": {"https://www.google.com/"}})
	share := v.share(page)
	share.Set("format", "json")

	resp, body := v.pass(page, "/cheap/page", share)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("got status %d, want %d:\n%s", resp.StatusCode, http.StatusOK, body)
	}
	if !hasAuthCookie(resp) {
		t.Error("no auth cookie")
	}
	var got struct {
		Redirect string `json:"redirect"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, body)
	}
	target, err := url.Parse(got.Redirect)
	if err != nil {
		t.Fatal(err)
	}
	if target.Path != "/cheap/page" || target.Query().Get("utm_source") != "google" {
		t.Errorf("redirect target %q lost the path or the referer attribution", got.Redirect)
	}

	if resp, body := v.get(got.Redirect, nil); !strings.Contains(body, "protected content") {
		t.Errorf("the cookie from the JSON response did not let the visitor in: %d %s", resp.StatusCode, body)
	}
}
