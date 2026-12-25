package monero

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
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
	v := newVerifier(maxSeeds, concurrency, 8*concurrency)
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

// fakeCaches stands in for RandomX caches so that tests can build many without
// allocating gigabytes. A cache counts as allocated from the start of its build
// until it is closed.
type fakeCaches struct {
	gate      chan struct{} // when set, a build waits until it is closed
	buildTime time.Duration // each build takes at least this long
	holdHash  chan struct{} // when set, a hash waits until it is closed
	started   chan [32]byte // the seed of every build, when it starts
	hashing   chan struct{} // a value for every hash, when it starts

	mu      sync.Mutex
	live    int
	maxLive int
	built   [][32]byte
	spans   []span
}

type span struct{ start, end time.Time }

func newFakeVerifier(t *testing.T, maxSeeds, concurrency, waiting int) (*verifier, *fakeCaches) {
	t.Helper()
	f := &fakeCaches{started: make(chan [32]byte, 1024), hashing: make(chan struct{}, 1024)}
	v := newVerifier(maxSeeds, concurrency, waiting)
	v.newCache = f.build
	t.Cleanup(v.close)
	return v, f
}

func (f *fakeCaches) build(seed [32]byte) (rxCache, error) {
	start := time.Now()
	f.mu.Lock()
	f.live++
	f.maxLive = max(f.maxLive, f.live)
	f.built = append(f.built, seed)
	f.mu.Unlock()

	f.started <- seed
	if f.gate != nil {
		<-f.gate
	}
	time.Sleep(f.buildTime)

	f.mu.Lock()
	f.spans = append(f.spans, span{start, time.Now()})
	f.mu.Unlock()
	return &fakeCache{f: f, seed: seed}, nil
}

// holdHashes makes hashes wait until the returned function runs, or the test
// ends.
func (f *fakeCaches) holdHashes(t *testing.T) (release func()) {
	f.holdHash = make(chan struct{})
	release = sync.OnceFunc(func() { close(f.holdHash) })
	t.Cleanup(release)
	return release
}

func (f *fakeCaches) report() (built [][32]byte, maxLive int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.built), f.maxLive
}

type fakeCache struct {
	f    *fakeCaches
	seed [32]byte
}

func (c *fakeCache) hash(input []byte) ([32]byte, error) {
	c.f.hashing <- struct{}{}
	if c.f.holdHash != nil {
		<-c.f.holdHash
	}
	return sha256.Sum256(append(c.seed[:], input...)), nil
}

func (c *fakeCache) close() {
	c.f.mu.Lock()
	c.f.live--
	c.f.mu.Unlock()
}

func seedN(n int) (seed [32]byte) {
	binary.LittleEndian.PutUint64(seed[:], uint64(n))
	return seed
}

func TestVerifierKeepsTwoSeeds(t *testing.T) {
	v, _ := newFakeVerifier(t, 2, 2, 16)
	seeds := [][32]byte{{1}, {2}, {3}}

	v.prepare(seeds[0])
	waitReady(t, v, seeds[0])
	v.prepare(seeds[1])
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

// A pool can send a new seed with every job. The verifier must still hold at
// most maxSeeds caches, build only the newest seed it was asked for, and leave
// the CPU mostly idle.
func TestVerifierSeedFlood(t *testing.T) {
	t.Run("skipped seeds are never built", func(t *testing.T) {
		v, f := newFakeVerifier(t, 2, 2, 16)
		f.gate = make(chan struct{})

		v.prepare(seedN(0))
		<-f.started
		for i := 1; i <= 100; i++ {
			v.prepare(seedN(i))
		}
		close(f.gate)
		waitReady(t, v, seedN(100))

		built, maxLive := f.report()
		if want := [][32]byte{seedN(0), seedN(100)}; !slices.Equal(built, want) {
			t.Errorf("built %d caches, want 2: the first seed and the newest", len(built))
		}
		if maxLive > 2 {
			t.Errorf("%d caches were allocated at once, want at most 2", maxLive)
		}
		for i := 1; i < 100; i++ {
			if v.ready(seedN(i)) {
				t.Errorf("seed %d is ready but was superseded", i)
			}
		}
	})

	t.Run("an evicted cache is freed before the next build", func(t *testing.T) {
		v, f := newFakeVerifier(t, 2, 2, 16)
		v.prepare(seedN(1))
		waitReady(t, v, seedN(1))
		v.prepare(seedN(2))
		waitReady(t, v, seedN(2))
		<-f.started
		<-f.started

		// A slow hash holds seed 1, the cache to evict next.
		release := f.holdHashes(t)
		hashed := make(chan error, 1)
		go func() {
			_, err := v.hash(t.Context(), seedN(1), nil)
			hashed <- err
		}()
		<-f.hashing

		v.prepare(seedN(3))
		select {
		case <-f.started:
			t.Error("seed 3 started building while seed 1 was still allocated")
		case <-time.After(200 * time.Millisecond):
		}

		release()
		if err := <-hashed; err != nil {
			t.Fatalf("the hash that held seed 1 failed: %v", err)
		}
		waitReady(t, v, seedN(3))

		if _, maxLive := f.report(); maxLive > 2 {
			t.Errorf("%d caches were allocated at once, want at most 2", maxLive)
		}
		if v.ready(seedN(1)) || !v.ready(seedN(2)) {
			t.Error("want seed 1 evicted and seed 2 kept")
		}
	})

	// Two pools on different seeds: the second pool's seed waits while the
	// builder rests, and the first pool's next job must not cancel it.
	t.Run("a known seed leaves another pool's waiting seed alone", func(t *testing.T) {
		v, f := newFakeVerifier(t, 2, 2, 16)
		f.buildTime = 200 * time.Millisecond
		v.prepare(seedN(1))
		waitReady(t, v, seedN(1))

		v.prepare(seedN(2))
		v.prepare(seedN(1))

		deadline := time.Now().Add(10 * time.Second)
		for !v.ready(seedN(2)) {
			if time.Now().After(deadline) {
				t.Fatal("the second pool's seed was never built")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !v.ready(seedN(1)) {
			t.Error("the first pool's seed was evicted")
		}
		if _, maxLive := f.report(); maxLive > 2 {
			t.Errorf("%d caches were allocated at once, want at most 2", maxLive)
		}
	})

	t.Run("builds leave the CPU idle nine tenths of the time", func(t *testing.T) {
		v, f := newFakeVerifier(t, 2, 2, 16)
		f.buildTime = 20 * time.Millisecond

		for i := range 3 {
			v.prepare(seedN(i))
			waitReady(t, v, seedN(i))
		}

		f.mu.Lock()
		defer f.mu.Unlock()
		for i := 1; i < len(f.spans); i++ {
			prev, next := f.spans[i-1], f.spans[i]
			took, gap := prev.end.Sub(prev.start), next.start.Sub(prev.end)
			if gap < 9*took {
				t.Errorf("build %d started %v after a build that took %v, want at least nine times as long", i, gap, took)
			}
		}
	})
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

func TestVerifierAdmission(t *testing.T) {
	// One hash at a time, and one more may wait for it.
	v, f := newFakeVerifier(t, 1, 1, 1)
	v.prepare(seedN(1))
	waitReady(t, v, seedN(1))

	release := f.holdHashes(t)
	first := make(chan error, 1)
	go func() {
		_, err := v.hash(t.Context(), seedN(1), nil)
		first <- err
	}()
	<-f.hashing

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start := time.Now()
	later := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := v.hash(ctx, seedN(1), nil)
			later <- err
		}()
	}

	// Whichever of the two arrives second finds the waiting place taken.
	select {
	case err := <-later:
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("want ErrBusy, got %v", err)
		}
		if waited := time.Since(start); waited > time.Second {
			t.Errorf("turned away after %v, want at once", waited)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no request was turned away while one hashed and one waited")
	}

	release()
	if err := <-first; err != nil {
		t.Errorf("the running hash failed: %v", err)
	}
	if err := <-later; err != nil {
		t.Errorf("the waiting hash failed: %v", err)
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
