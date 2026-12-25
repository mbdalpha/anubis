package monero

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"

	"git.gammaspectra.live/P2Pool/go-randomx/v4"
)

var ErrSeedUnavailable = errors.New("monero: no RandomX cache for this seed hash")

// verifier recomputes RandomX hashes in light mode. It keeps the cache of at
// most maxSeeds seed hashes, builds each one off the request path, and bounds
// how many hashes run at once.
type verifier struct {
	flags    randomx.Flags
	maxSeeds int
	slots    chan struct{}

	mu    sync.Mutex
	seeds []*seedCache // newest first
}

// seedCache is the 256 MiB RandomX cache for one seed hash, and idle VMs that
// read it.
type seedCache struct {
	seed  [32]byte
	ready chan struct{} // closed when the build finished, failed or not
	cache *randomx.Cache
	vms   chan *randomx.VM

	// Hashes hold use shared. Releasing the memory takes it exclusively.
	use    sync.RWMutex
	closed bool
}

func newVerifier(maxSeeds, concurrency int) *verifier {
	return &verifier{
		// RandomX v1, which Monero uses since hard fork 12. W^X costs a few
		// mprotect calls per hash and keeps JIT pages from being writable and
		// executable at once.
		flags:    randomx.GetFlags() | randomx.RANDOMX_FLAG_SECURE,
		maxSeeds: maxSeeds,
		slots:    make(chan struct{}, concurrency),
	}
}

// prepare starts building the cache for seed unless it exists, and releases
// the oldest cache beyond maxSeeds.
func (v *verifier) prepare(seed [32]byte) {
	v.mu.Lock()
	if v.find(seed) != nil {
		v.mu.Unlock()
		return
	}

	sc := &seedCache{
		seed:  seed,
		ready: make(chan struct{}),
		vms:   make(chan *randomx.VM, cap(v.slots)),
	}
	v.seeds = append([]*seedCache{sc}, v.seeds...)
	var evicted []*seedCache
	if len(v.seeds) > v.maxSeeds {
		evicted = v.seeds[v.maxSeeds:]
		v.seeds = v.seeds[:v.maxSeeds:v.maxSeeds]
	}
	v.mu.Unlock()

	for _, old := range evicted {
		go old.release()
	}
	go v.build(sc)
}

func (v *verifier) build(sc *seedCache) {
	defer close(sc.ready)

	cache, err := randomx.NewCache(v.flags)
	if err != nil {
		// Forget the seed so that the next job tries again.
		v.mu.Lock()
		v.seeds = removeSeed(v.seeds, sc)
		v.mu.Unlock()
		return
	}
	cache.Init(sc.seed[:])
	sc.cache = cache
}

func removeSeed(seeds []*seedCache, sc *seedCache) []*seedCache {
	out := seeds[:0]
	for _, s := range seeds {
		if s != sc {
			out = append(out, s)
		}
	}
	return out
}

// find needs v.mu.
func (v *verifier) find(seed [32]byte) *seedCache {
	for _, sc := range v.seeds {
		if sc.seed == seed {
			return sc
		}
	}
	return nil
}

// builtCache returns seed's cache once its build finished.
func (v *verifier) builtCache(seed [32]byte) *seedCache {
	v.mu.Lock()
	sc := v.find(seed)
	v.mu.Unlock()
	if sc == nil {
		return nil
	}
	select {
	case <-sc.ready:
		if sc.cache == nil {
			return nil
		}
		return sc
	default:
		return nil
	}
}

// ready reports whether hashes for seed can be checked right now.
func (v *verifier) ready(seed [32]byte) bool {
	return v.builtCache(seed) != nil
}

// hash computes the RandomX hash of input under seed. It waits for a free
// hashing slot until ctx ends.
func (v *verifier) hash(ctx context.Context, seed [32]byte, input []byte) ([32]byte, error) {
	var out [32]byte

	sc := v.builtCache(seed)
	if sc == nil {
		return out, ErrSeedUnavailable
	}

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

	var vm *randomx.VM
	select {
	case vm = <-sc.vms:
	default:
		var err error
		if vm, err = randomx.NewVM(v.flags, sc.cache, nil); err != nil {
			return out, err
		}
	}
	vm.CalculateHash(input, &out)
	// Holding a hashing slot means fewer than cap(sc.vms) VMs are out.
	sc.vms <- vm
	return out, nil
}

// release frees the cache and its VMs once no hash uses them.
func (sc *seedCache) release() {
	<-sc.ready
	sc.use.Lock()
	defer sc.use.Unlock()

	sc.closed = true
	for {
		select {
		case vm := <-sc.vms:
			vm.Close()
		default:
			if sc.cache != nil {
				sc.cache.Close()
			}
			return
		}
	}
}

// close releases every cache. Only tests need it: the verifier otherwise lives
// as long as the process.
func (v *verifier) close() {
	v.mu.Lock()
	seeds := v.seeds
	v.seeds = nil
	v.mu.Unlock()

	for _, sc := range seeds {
		sc.release()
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
