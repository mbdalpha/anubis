package monero

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum/stratumtest"
)

// Checks of one challenge's share that arrive together, such as the page
// asking again while the first check waits for a hashing slot, cost one hash
// between them and get the same answer.
func TestShareCheckHashesOnce(t *testing.T) {
	v, f := newFakeVerifier(t, 2, 2, 16)
	h := newHarness(t, newImpl(t.Context(), v), stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
	got := h.issue()
	nonce, hash := h.mine(got.data.Mining, true)
	for len(f.hashing) > 0 {
		<-f.hashing
	}

	release := f.holdHashes(t)
	const checks = 8
	results := make(chan result, checks)
	for range checks {
		go func() {
			res, _ := h.check(got.challenge, shareForm(nonce, hash))
			results <- res
		}()
	}
	<-f.hashing
	time.Sleep(100 * time.Millisecond)
	release()

	for range checks {
		if res := <-results; res != resultSuccess {
			t.Errorf("a check found %q, want %q", res, resultSuccess)
		}
	}
	if n := len(f.hashing); n != 0 {
		t.Errorf("the checks hashed %d more times, want once in all", n)
	}
	if err := h.validate(got.challenge, passForm); err != nil {
		t.Fatal(err)
	}
}

// Share checks beyond the limit are turned away at once, and the challenge
// can still be checked afterwards.
func TestShareChecksAreBounded(t *testing.T) {
	v, _ := newFakeVerifier(t, 2, 2, 16)
	h := newHarness(t, newImpl(t.Context(), v), stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
	got := h.issue()
	nonce, hash := h.mine(got.data.Mining, true)
	form := url.Values{"id": {got.challenge.ID}}
	for k, val := range shareForm(nonce, hash) {
		form.Set(k, val)
	}

	checker := h.impl.shareChecker(h.logger(), h.cfg, h.store)
	post := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, CheckSharePath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		checker.ServeHTTP(w, r)
		return w
	}

	for range maxChecks {
		h.impl.checks <- struct{}{}
	}
	if w := post(); w.Code != http.StatusServiceUnavailable {
		t.Errorf("with every place taken: got status %d, want %d", w.Code, http.StatusServiceUnavailable)
	}
	for range maxChecks {
		<-h.impl.checks
	}
	if w := post(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), string(resultSuccess)) {
		t.Errorf("with places free again: got %d %q, want a success", w.Code, w.Body)
	}
}

// A client that never finishes sending its share gets cut off.
func TestShareCheckBodyDeadline(t *testing.T) {
	v, _ := newFakeVerifier(t, 2, 2, 16)
	h := newHarness(t, newImpl(t.Context(), v), stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
	ts := httptest.NewServer(h.impl.shareChecker(h.logger(), h.cfg, h.store))
	t.Cleanup(ts.Close)

	conn, err := net.Dial("tcp", ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n\r\nid=", CheckSharePath)

	if err := conn.SetReadDeadline(time.Now().Add(bodyTimeout + 5*time.Second)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("the server kept waiting for the rest of the share: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("got status %d, want %d", resp.StatusCode, http.StatusBadRequest)
	}
}
