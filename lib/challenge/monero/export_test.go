package monero

import (
	"encoding/hex"
	"sync"
	"testing"

	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum"
)

// Mine searches a visitor's nonce range with the process-wide verifier, as the
// browser does, for a hash that meets difficulty.
func Mine(t testing.TB, blobHex, seedHex string, difficulty int) (nonce, hash string) {
	t.Helper()

	blob, err := hex.DecodeString(blobHex)
	if err != nil {
		t.Fatal(err)
	}
	var seed [32]byte
	if _, err := hex.Decode(seed[:], []byte(seedHex)); err != nil {
		t.Fatal(err)
	}

	for low := range 1 << 16 {
		blob[stratum.NonceOffset] = byte(low)
		blob[stratum.NonceOffset+1] = byte(low >> 8)
		got, err := impl.verifier.hash(t.Context(), seed, blob)
		if err != nil {
			t.Fatal(err)
		}
		if meetsDifficulty(got, difficulty) {
			return hex.EncodeToString(blob[stratum.NonceOffset:stratum.NonceEnd]), hex.EncodeToString(got[:])
		}
	}
	t.Fatal("searched the whole nonce range")
	return "", ""
}

// HoldVerifier takes every place in the process-wide verifier's queue until
// the returned function runs or the test ends, so that no share can be checked.
func HoldVerifier(t testing.TB) (release func()) {
	t.Helper()
	for range cap(impl.verifier.admitted) {
		impl.verifier.admitted <- struct{}{}
	}
	release = sync.OnceFunc(func() {
		for range cap(impl.verifier.admitted) {
			<-impl.verifier.admitted
		}
	})
	t.Cleanup(release)
	return release
}
