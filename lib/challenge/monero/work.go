package monero

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum"
)

// templateKey identifies the work in a job by what gets hashed: the seed and
// the blob without its nonce. Job IDs are the pool's choice and say nothing
// about the work.
func templateKey(seed [32]byte, blob []byte) [32]byte {
	h := sha256.New()
	h.Write(seed[:])
	h.Write(blob[:stratum.NonceOffset])
	h.Write(blob[stratum.NonceEnd:])
	var key [32]byte
	h.Sum(key[:0])
	return key
}

// workID names a job's work in logs. It is ours, not a string from the pool,
// which may repeat the wallet or password in anything it sends.
func workID(seed [32]byte, blob []byte) string {
	key := templateKey(seed, blob)
	return hex.EncodeToString(key[:6])
}
