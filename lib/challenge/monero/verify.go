package monero

import (
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"sync"
	"time"

	"git.gammaspectra.live/P2Pool/go-randomx/v4"
)

var (
	ErrSeedUnavailable = errors.New("monero: no RandomX cache for this seed hash")
	ErrBusy            = errors.New("monero: too many shares are waiting to be checked")
)

// restPerBuild is how many times as long as a build took the builder idles
// before it starts the next one. A pool that keeps changing seeds then costs at
// most a tenth of one core.
const restPerBuild = 9

// verifier recomputes RandomX hashes in light mode. One goroutine builds the
// caches, one at a time and off the request path. At most maxSeeds caches are
// allocated at any moment, counting the one being built and any being freed:
// the least recently requested cache is freed before a build starts. A bounded
// number of hashes may run or wait to run; the rest are turned away at once.
type verifier struct {
	newCache buildFunc
	maxSeeds int
	admitted chan struct{} // one per hash that runs or waits for a slot
	slots    chan struct{} // one per hash that may run at once

	mu        sync.Mutex
	seeds     []*seedCache // built, most recently requested first
	building  *[32]byte
	pending   *[32]byte // the newest requested seed that is not built or being built
	builder   bool      // whether the builder goroutine runs
	nextBuild time.Time // the builder rests until then
	closed    bool
}

// seedCache is the cache for one seed hash.
type seedCache struct {
	seed  [32]byte
	cache rxCache

	// Hashes hold use shared. Freeing the cache takes it exclusively.
	use    sync.RWMutex
	closed bool
}

func newVerifier(maxSeeds, concurrency, waiting int) *verifier {
	return &verifier{
		// RandomX v1, which Monero uses since hard fork 12. W^X costs a few
		// mprotect calls per hash and keeps JIT pages from being writable and
		// executable at once.
		newCache: buildRandomX(randomx.GetFlags()|randomx.RANDOMX_FLAG_SECURE, concurrency),
		maxSeeds: maxSeeds,
		admitted: make(chan struct{}, concurrency+waiting),
		slots:    make(chan struct{}, concurrency),
	}
}

// prepare asks for seed's cache. A seed that is built or being built stays,
// and leaves the seed waiting to be built alone: another pool may need it. Any
// other seed replaces the one waiting to be built, which is never built.
func (v *verifier) prepare(seed [32]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if i := v.index(seed); i >= 0 {
		sc := v.seeds[i]
		v.seeds = slices.Insert(slices.Delete(v.seeds, i, i+1), 0, sc)
		return
	}
	if v.building != nil && *v.building == seed {
		return
	}

	v.pending = &seed
	if !v.builder {
		v.builder = true
		go v.buildPending()
	}
}

// buildPending builds the pending seed until there is none.
func (v *verifier) buildPending() {
	v.mu.Lock()
	defer v.mu.Unlock()

	for v.pending != nil && !v.closed {
		if wait := time.Until(v.nextBuild); wait > 0 {
			v.mu.Unlock()
			time.Sleep(wait)
			v.mu.Lock()
			continue
		}

		seed := *v.pending
		v.pending = nil
		v.building = &seed
		var evicted []*seedCache
		if keep := v.maxSeeds - 1; len(v.seeds) > keep {
			evicted = v.seeds[keep:]
			v.seeds = slices.Clone(v.seeds[:keep])
		}
		v.mu.Unlock()

		for _, sc := range evicted {
			sc.release()
		}
		start := time.Now()
		cache, err := v.newCache(seed)
		took := time.Since(start)

		v.mu.Lock()
		v.building = nil
		v.nextBuild = time.Now().Add(restPerBuild * took)
		switch {
		case err != nil:
			// The next job with this seed asks again.
		case v.closed:
			cache.close()
		default:
			v.seeds = slices.Insert(v.seeds, 0, &seedCache{seed: seed, cache: cache})
		}
	}
	v.builder = false
}

// index needs v.mu.
func (v *verifier) index(seed [32]byte) int {
	return slices.IndexFunc(v.seeds, func(sc *seedCache) bool { return sc.seed == seed })
}

// built returns seed's cache if it is built.
func (v *verifier) built(seed [32]byte) *seedCache {
	v.mu.Lock()
	defer v.mu.Unlock()
	if i := v.index(seed); i >= 0 {
		return v.seeds[i]
	}
	return nil
}

// ready reports whether hashes for seed can be checked right now.
func (v *verifier) ready(seed [32]byte) bool {
	return v.built(seed) != nil
}

// hash computes the RandomX hash of input under seed. It waits for a free
// hashing slot until ctx ends, or fails with ErrBusy when too many hashes
// already wait.
func (v *verifier) hash(ctx context.Context, seed [32]byte, input []byte) ([32]byte, error) {
	var out [32]byte

	sc := v.built(seed)
	if sc == nil {
		return out, ErrSeedUnavailable
	}

	select {
	case v.admitted <- struct{}{}:
	default:
		return out, ErrBusy
	}
	defer func() { <-v.admitted }()

	select {
	case v.slots <- struct{}{}:
	case <-ctx.Done():
		return out, ctx.Err()
	}
	defer func() { <-v.slots }()

	sc.use.RLock()
	defer sc.use.RUnlock()
	if sc.closed {
		return out, ErrSeedUnavailable
	}

	return sc.cache.hash(input)
}

// release frees the cache once no hash uses it.
func (sc *seedCache) release() {
	sc.use.Lock()
	defer sc.use.Unlock()

	sc.closed = true
	sc.cache.close()
}

// close frees every cache and stops building. Only tests need it: the verifier
// otherwise lives as long as the process.
func (v *verifier) close() {
	v.mu.Lock()
	seeds := v.seeds
	v.seeds = nil
	v.closed = true
	v.mu.Unlock()

	for _, sc := range seeds {
		sc.release()
	}
}

// rxCache hashes under one seed hash. close is never called during a hash.
type rxCache interface {
	hash(input []byte) ([32]byte, error)
	close()
}

// buildFunc makes the cache for a seed hash. Tests swap in one that allocates
// nothing.
type buildFunc func(seed [32]byte) (rxCache, error)

// buildRandomX builds go-randomx's 256 MiB light-mode cache, with an idle VM
// for each of up to concurrency hashes.
func buildRandomX(flags randomx.Flags, concurrency int) buildFunc {
	return func(seed [32]byte) (rxCache, error) {
		cache, err := randomx.NewCache(flags)
		if err != nil {
			return nil, err
		}
		cache.Init(seed[:])
		return &randomxCache{flags: flags, cache: cache, vms: make(chan *randomx.VM, concurrency)}, nil
	}
}

type randomxCache struct {
	flags randomx.Flags
	cache *randomx.Cache
	vms   chan *randomx.VM // idle
}

func (c *randomxCache) hash(input []byte) ([32]byte, error) {
	var out [32]byte
	var vm *randomx.VM
	select {
	case vm = <-c.vms:
	default:
		var err error
		if vm, err = randomx.NewVM(c.flags, c.cache, nil); err != nil {
			return out, err
		}
	}
	vm.CalculateHash(input, &out)
	select {
	case c.vms <- vm:
	default:
		vm.Close()
	}
	return out, nil
}

func (c *randomxCache) close() {
	for {
		select {
		case vm := <-c.vms:
			vm.Close()
		default:
			c.cache.Close()
			return
		}
	}
}

// meetsDifficulty reports whether hash is worth 2^n expected hashes: its last
// eight bytes, read as a little-endian integer, are below 2^(64-n).
func meetsDifficulty(hash [32]byte, n int) bool {
	v := binary.LittleEndian.Uint64(hash[24:])
	switch {
	case n <= 0:
		return true
	case n >= 64:
		return v == 0
	default:
		return v>>(64-n) == 0
	}
}

// meetsTarget reports whether hash is a share under the pool's target.
func meetsTarget(hash [32]byte, target uint64) bool {
	return binary.LittleEndian.Uint64(hash[24:]) < target
}
