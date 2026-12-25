package monero_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/lib"
	"github.com/TecharoHQ/anubis/lib/challenge/monero"
)

// The page has a mined share checked with fetch, then passes the challenge
// with a navigation, like every other method. These tests send what the
// page sends.

// headerRules picks the rule from a header that a fetch and a navigation send
// differently.
const headerRules = `bots:
  - name: pages
    headers_regex:
      Sec-Fetch-Mode: ^navigate$
    action: CHALLENGE
    challenge:
      algorithm: monero
      difficulty: 1
  - name: everything-else
    path_regex: .*
    action: CHALLENGE
    challenge:
      algorithm: monero
      difficulty: 3
`

// The share check evaluates no policy and needs no cookie, so a fetch with
// other headers than the page, and without the page's cookies, still gets
// the share checked. The navigation that follows passes the challenge.
func TestShareCheckThenPass(t *testing.T) {
	site, _ := startSite(t, headerRules, 1, "/page", lib.Options{})
	v := newVisitor(t, site)
	page := v.challenge("/page", nil)

	cookieless := newVisitor(t, site)
	if resp, result := cookieless.checkShare(v.mine(page)); result != "success" {
		t.Fatalf("the share check answered %d %q", resp.StatusCode, result)
	}

	resp, body := v.pass(page, "/page", url.Values{"proof": {"share"}})
	if resp.StatusCode != http.StatusFound || !hasAuthCookie(resp) {
		t.Fatalf("passing the checked challenge failed with status %d:\n%s", resp.StatusCode, body)
	}
	if _, body := v.get(resp.Header.Get("Location"), navigation(nil)); !strings.Contains(body, "protected content") {
		t.Errorf("the cookie did not let the visitor in: %s", body)
	}

	t.Run("another visitor's challenge has no checked share", func(t *testing.T) {
		other := newVisitor(t, site)
		page := other.challenge("/page", nil)
		resp, body := other.pass(page, "/page", url.Values{"proof": {"share"}})
		if resp.StatusCode != http.StatusForbidden || hasAuthCookie(resp) {
			t.Fatalf("got status %d, want %d:\n%s", resp.StatusCode, http.StatusForbidden, body)
		}
	})
}

// The reply to a share check can be lost. Asking again returns the stored
// result: the share is hashed and sent to the pool once.
func TestShareCheckAfterALostReply(t *testing.T) {
	site, shares := startSite(t, twoRules, 1, "/cheap/page", lib.Options{})
	v := newVisitor(t, site)
	page := v.challenge("/cheap/page", nil)
	form := v.mine(page)

	for range 2 {
		if resp, result := v.checkShare(form); result != "success" {
			t.Fatalf("the share check answered %d %q", resp.StatusCode, result)
		}
	}
	select {
	case <-shares:
	case <-time.After(5 * time.Second):
		t.Fatal("the share never reached the pool")
	}
	select {
	case sub := <-shares:
		t.Errorf("the share reached the pool twice: %+v", sub)
	case <-time.After(300 * time.Millisecond):
	}

	resp, body := v.pass(page, "/cheap/page", url.Values{"proof": {"share"}})
	if resp.StatusCode != http.StatusFound || !hasAuthCookie(resp) {
		t.Fatalf("passing the checked challenge failed with status %d:\n%s", resp.StatusCode, body)
	}
}

// A share check that can't be answered leaves the challenge open for the
// standard check.
func TestShareCheckFailuresKeepTheChallengeOpen(t *testing.T) {
	site, _ := startSite(t, twoRules, 1, "/cheap/page", lib.Options{})

	for _, tt := range []struct {
		name   string
		check  func(v *visitor, form url.Values) (*http.Response, string)
		status int
		result string
	}{
		{"too large", func(v *visitor, form url.Values) (*http.Response, string) {
			form.Set("padding", strings.Repeat("x", 2<<10))
			return v.checkShare(form)
		}, http.StatusRequestEntityTooLarge, ""},
		{"no challenge ID", func(v *visitor, form url.Values) (*http.Response, string) {
			form.Del("id")
			return v.checkShare(form)
		}, http.StatusBadRequest, ""},
		{"malformed nonce", func(v *visitor, form url.Values) (*http.Response, string) {
			form.Set("nonce", "zz")
			return v.checkShare(form)
		}, http.StatusBadRequest, ""},
		{"forged hash", func(v *visitor, form url.Values) (*http.Response, string) {
			form.Set("hash", strings.Repeat("ab", 24)+strings.Repeat("00", 8))
			return v.checkShare(form)
		}, http.StatusOK, "rejected"},
		{"verifier busy", func(v *visitor, form url.Values) (*http.Response, string) {
			defer monero.HoldVerifier(v.t)()
			return v.checkShare(form)
		}, http.StatusOK, "unavailable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := newVisitor(t, site)
			page := v.challenge("/cheap/page", nil)

			resp, result := tt.check(v, v.mine(page))
			if resp.StatusCode != tt.status || result != tt.result {
				t.Fatalf("got %d %q, want %d %q", resp.StatusCode, result, tt.status, tt.result)
			}
			if hasAuthCookie(resp) {
				t.Error("the share check set an auth cookie")
			}

			resp, body := v.pass(page, "/cheap/page", url.Values{"proof": {"share"}})
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("a challenge without a good share passed with status %d", resp.StatusCode)
			}
			resp, body = v.pass(page, "/cheap/page", v.sha256(page))
			if resp.StatusCode != http.StatusFound || !hasAuthCookie(resp) {
				t.Fatalf("the standard check on the same challenge failed with status %d:\n%s", resp.StatusCode, body)
			}
		})
	}
}
