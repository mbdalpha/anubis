package monero

import (
	"encoding/hex"
	"testing"

	"git.gammaspectra.live/P2Pool/go-randomx/v4"
)

// The reference vector from tevador/RandomX. web/js/worker/randomx.test.mjs
// checks the same vector against the browser library.
const (
	vectorKey   = "test key 000"
	vectorInput = "This is a test"
	vectorHash  = "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f"
)

func TestRandomXReferenceVector(t *testing.T) {
	flags := randomx.GetFlags()

	cache, err := randomx.NewCache(flags)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cache.Close() })
	cache.Init([]byte(vectorKey))

	vm, err := randomx.NewVM(flags, cache, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vm.Close() })

	var got [randomx.RANDOMX_HASH_SIZE]byte
	vm.CalculateHash([]byte(vectorInput), &got)

	if hex.EncodeToString(got[:]) != vectorHash {
		t.Fatalf("wrong hash: got %x, want %s", got, vectorHash)
	}
}
