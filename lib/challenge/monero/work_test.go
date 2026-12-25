package monero

import (
	"errors"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum"
	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum/stratumtest"
)

// jobAt is a job whose template is made of fill and stamped ts.
func jobAt(fill byte, ts time.Time) stratum.Job {
	return stratum.Job{ID: "pool-chosen", Blob: mustHex(stratumtest.BlobAt(fill, ts)), SeedHash: seedN(1)}
}

func mustClaim(t *testing.T, rs *ranges, job stratum.Job, now time.Time) []byte {
	t.Helper()
	blob, err := rs.claim(job, now)
	if err != nil {
		t.Fatal(err)
	}
	return blob
}

func TestRangesWindow(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, tt := range []struct {
		name string
		ts   time.Time
		err  error
	}{
		{"now", now, nil},
		{"at the window's start", now.Add(-workWindow), nil},
		{"at the window's end", now.Add(workWindow), nil},
		{"older than the window", now.Add(-workWindow - time.Second), errStaleWork},
		{"later than the window", now.Add(workWindow + time.Second), errStaleWork},
		{"zero", time.Unix(0, 0), errStaleWork},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := newRanges().claim(jobAt(0xaa, tt.ts), now); !errors.Is(err, tt.err) {
				t.Errorf("want %v, got %v", tt.err, err)
			}
		})
	}
}

// Dropping a template's count is safe only because the template can never be
// handed out again, even when the clock steps back.
func TestRangesNeverReviveATemplate(t *testing.T) {
	rs := newRanges()
	now := time.Unix(1_800_000_000, 0)
	old := jobAt(0xaa, now)
	mustClaim(t, rs, old, now)

	// Much later a new template arrives, and the old count is dropped.
	later := now.Add(workWindow + time.Minute)
	mustClaim(t, rs, jobAt(0xbb, later), later)
	if len(rs.templates) != 1 {
		t.Fatalf("%d templates are counted, want the old one dropped", len(rs.templates))
	}

	for _, at := range []time.Time{later, now} {
		if _, err := rs.claim(old, at); !errors.Is(err, errStaleWork) {
			t.Errorf("the dropped template at %v: want errStaleWork, got %v", at, err)
		}
	}
}

func TestRangesBounded(t *testing.T) {
	rs := newRanges()
	now := time.Unix(1_800_000_000, 0)
	for i := range maxTemplates {
		mustClaim(t, rs, jobAt(byte(i), now.Add(time.Duration(i>>8)*time.Second)), now)
	}
	if _, err := rs.claim(jobAt(0xaa, now.Add(time.Hour)), now); !errors.Is(err, errTooManyTemplates) {
		t.Fatalf("want errTooManyTemplates, got %v", err)
	}

	// Once the counted templates age out, new ones are counted again.
	later := now.Add(workWindow + time.Hour)
	mustClaim(t, rs, jobAt(0xaa, later), later)
	if len(rs.templates) != 1 {
		t.Errorf("%d templates are counted, want 1", len(rs.templates))
	}
}

func TestRangesPerTemplate(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)

	t.Run("job IDs don't matter", func(t *testing.T) {
		rs := newRanges()
		a, b := jobAt(0xaa, now), jobAt(0xaa, now)
		a.ID, b.ID = "1", "2"
		if string(mustClaim(t, rs, a, now)) == string(mustClaim(t, rs, b, now)) {
			t.Error("the same template under two job IDs handed out one range twice")
		}
	})

	t.Run("the seed is part of the template", func(t *testing.T) {
		rs := newRanges()
		a, b := jobAt(0xaa, now), jobAt(0xaa, now)
		b.SeedHash = seedN(2)
		if string(mustClaim(t, rs, a, now)) != string(mustClaim(t, rs, b, now)) {
			t.Error("two seeds shared one count")
		}
	})

	t.Run("nicehash", func(t *testing.T) {
		rs := newRanges()
		job := jobAt(0xaa, now)
		job.Nicehash = true
		job.Blob[stratum.NonceOffset+3] = 0x5a
		seen := map[string]bool{}
		for range 256 {
			blob := mustClaim(t, rs, job, now)
			if blob[stratum.NonceOffset+3] != 0x5a {
				t.Fatal("a range overwrote the byte the pool reserves")
			}
			seen[string(blob)] = true
		}
		if len(seen) != 256 {
			t.Errorf("got %d distinct ranges, want 256", len(seen))
		}
		if _, err := rs.claim(job, now); !errors.Is(err, errSlotsUsed) {
			t.Errorf("a 257th range: want errSlotsUsed, got %v", err)
		}

		// The same template without nicehash would lay out ranges that can
		// collide with these.
		job.Nicehash = false
		if _, err := rs.claim(job, now); !errors.Is(err, errSlotsUsed) {
			t.Errorf("the template in the other layout: want errSlotsUsed, got %v", err)
		}
	})
}
