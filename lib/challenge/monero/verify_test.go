package monero

import (
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"
)

// A mainnet P2Pool share, from go-randomx's tests:
// https://p2pool.observer/share/b33204a77a1032640ebd6ffdcc12fa8775537c9159b78cb630727273e0906f8c
var (
	liveSeed = mustSeed("bf513dbe52c22b09e65edae222ec902d6adb75585a0141b81a165f0fb0c9c0bc")
	liveBlob = mustHex("1010d5d0aeb80634970333ba5b798d783d5fb50e0d3e01ab84762c287edf1d08a2a390768e5fdd98070175a0e311f131598a2b7451f270e6c530f4aa26b8cbc5beea6ed97377f74b12cf1123")
	liveHash = mustHash("811164b01ae9b50187db2b220df874d677c670f1b2463681c75a431a01000000")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func mustSeed(s string) (out [32]byte) {
	copy(out[:], mustHex(s))
	return out
}

func mustHash(s string) (out [32]byte) {
	copy(out[:], mustHex(s))
	return out
}

func newTestVerifier(t testing.TB, maxSeeds, concurrency int) *verifier {
	t.Helper()
	v := newVerifier(maxSeeds, concurrency)
	t.Cleanup(v.close)
	return v
}

func waitReady(t testing.TB, v *verifier, seed [32]byte) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for !v.ready(seed) {
		if time.Now().After(deadline) {
			t.Fatalf("cache for seed %x was never built", seed[:4])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestVerifierRealShare(t *testing.T) {
	v := newTestVerifier(t, 2, 2)

	if _, err := v.hash(t.Context(), liveSeed, liveBlob); !errors.Is(err, ErrSeedUnavailable) {
		t.Fatalf("hash before prepare: want ErrSeedUnavailable, got %v", err)
	}

	v.prepare(liveSeed)
	waitReady(t, v, liveSeed)

	got, err := v.hash(t.Context(), liveSeed, liveBlob)
	if err != nil {
		t.Fatal(err)
	}
	if got != liveHash {
		t.Fatalf("got %x, want %x", got, liveHash)
	}

	// The share's last eight bytes are 0x011a435ac7, a little over 2^32.
	if !meetsDifficulty(got, 31) || meetsDifficulty(got, 32) {
		t.Error("the share should meet difficulty 31 and not 32")
	}

	t.Run("concurrent hashes reuse VMs and agree", func(t *testing.T) {
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for range 8 {
			wg.Go(func() {
				h, err := v.hash(t.Context(), liveSeed, liveBlob)
				if err == nil && h != liveHash {
					err = errors.New("wrong hash under concurrency")
				}
				errs <- err
			})
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Error(err)
			}
		}
	})
}

func TestVerifierKeepsTwoSeeds(t *testing.T) {
	v := newTestVerifier(t, 2, 1)
	seeds := [][32]byte{{1}, {2}, {3}}

	v.prepare(seeds[0])
	v.prepare(seeds[1])
	waitReady(t, v, seeds[0])
	waitReady(t, v, seeds[1])

	v.prepare(seeds[1]) // already there, no rebuild and no eviction
	if !v.ready(seeds[0]) {
		t.Fatal("preparing a known seed evicted another one")
	}

	v.prepare(seeds[2])
	waitReady(t, v, seeds[2])

	if v.ready(seeds[0]) {
		t.Error("the oldest seed should have been evicted")
	}
	if _, err := v.hash(t.Context(), seeds[0], liveBlob); !errors.Is(err, ErrSeedUnavailable) {
		t.Errorf("hash with an evicted seed: want ErrSeedUnavailable, got %v", err)
	}
	for _, seed := range seeds[1:] {
		if _, err := v.hash(t.Context(), seed, liveBlob); err != nil {
			t.Errorf("seed %x: %v", seed[:1], err)
		}
	}
}

func TestVerifierBoundsConcurrency(t *testing.T) {
	v := newTestVerifier(t, 1, 1)
	v.prepare(liveSeed)
	waitReady(t, v, liveSeed)

	// Take the only hashing slot, as a slow verification would.
	v.slots <- struct{}{}
	t.Cleanup(func() { <-v.slots })

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := v.hash(ctx, liveSeed, liveBlob); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the hash to give up waiting, got %v", err)
	}
}

func TestMeetsDifficulty(t *testing.T) {
	tail := func(b ...byte) (h [32]byte) {
		copy(h[24:], b)
		return h
	}

	for _, tt := range []struct {
		name string
		hash [32]byte
		n    int
		want bool
	}{
		{"zero difficulty takes anything", tail(0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff), 0, true},
		{"top bit set fails difficulty 1", tail(0, 0, 0, 0, 0, 0, 0, 0x80), 1, false},
		{"top bit clear meets difficulty 1", tail(0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f), 1, true},
		{"top byte zero meets difficulty 8", tail(0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00), 8, true},
		{"top byte zero fails difficulty 9", tail(0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x80, 0x00), 9, false},
		{"bytes before the tail don't count", [32]byte{0: 0xff, 23: 0xff}, 64, true},
		{"difficulty 64 needs an all-zero tail", tail(1), 64, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := meetsDifficulty(tt.hash, tt.n); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

// BenchmarkVerifierHash measures what one share costs the server: a light-mode
// RandomX hash with the cache built and a VM ready. The docs quote it.
func BenchmarkVerifierHash(b *testing.B) {
	v := newTestVerifier(b, 1, 1)

	start := time.Now()
	v.prepare(liveSeed)
	waitReady(b, v, liveSeed)
	b.Logf("building the cache took %v", time.Since(start))

	if _, err := v.hash(b.Context(), liveSeed, liveBlob); err != nil {
		b.Fatal(err)
	}

	for b.Loop() {
		if _, err := v.hash(b.Context(), liveSeed, liveBlob); err != nil {
			b.Fatal(err)
		}
	}
}
