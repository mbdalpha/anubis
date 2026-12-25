package monero

import (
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
