// Package stratum is a client for the Monero flavour of the stratum mining
// protocol, as spoken by xmrig and most Monero pools.
package stratum

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// NonceOffset is where the 4-byte little-endian nonce sits in a hashing blob.
// It holds while the block header's version and timestamp varints are one and
// five bytes long, which is true for every Monero block until the year 2514.
const NonceOffset = 39

// NonceEnd is the first byte after the nonce.
const NonceEnd = NonceOffset + 4

const maxBlobSize = 256

var ErrInvalidJob = errors.New("stratum: invalid job")

// Job is a unit of work from the pool, parsed once from its JSON form.
type Job struct {
	ID       string   `json:"id"`
	Blob     []byte   `json:"blob"`
	SeedHash [32]byte `json:"seedHash"`
	Height   uint64   `json:"height"`
	// Target is the share target: a hash is worth submitting when its last
	// eight bytes, read as a little-endian integer, are below it.
	Target uint64 `json:"target"`
	// Nicehash is set when the pool reserves the nonce's top byte.
	Nicehash bool `json:"nicehash"`
}

// Carries reports whether input, a hashing blob with its nonce filled in, is
// this job's work: the same seed, and the same bytes outside the part of the
// nonce that miners choose. With nicehash the pool chooses the nonce's top
// byte, so that byte must match too.
func (j Job) Carries(seed [32]byte, input []byte) bool {
	if seed != j.SeedHash || len(input) != len(j.Blob) {
		return false
	}
	free := NonceEnd
	if j.Nicehash {
		free--
	}
	return bytes.Equal(input[:NonceOffset], j.Blob[:NonceOffset]) && bytes.Equal(input[free:], j.Blob[free:])
}

type wireJob struct {
	Blob     string `json:"blob"`
	JobID    string `json:"job_id"`
	Target   string `json:"target"`
	SeedHash string `json:"seed_hash"`
	Algo     string `json:"algo"`
	Height   uint64 `json:"height"`
}

func (w wireJob) parse(nicehash bool) (Job, error) {
	if w.JobID == "" || len(w.JobID) > 128 {
		return Job{}, fmt.Errorf("%w: job_id %q", ErrInvalidJob, w.JobID)
	}

	if w.Algo != "" && w.Algo != "rx/0" {
		return Job{}, fmt.Errorf("%w: algo %q is not rx/0", ErrInvalidJob, w.Algo)
	}

	blob, err := hex.DecodeString(w.Blob)
	if err != nil || len(blob) < NonceEnd || len(blob) > maxBlobSize {
		return Job{}, fmt.Errorf("%w: blob of %d hex characters", ErrInvalidJob, len(w.Blob))
	}
	if _, off, err := header(blob); err != nil || off != NonceOffset {
		return Job{}, fmt.Errorf("%w: nonce is not at offset %d", ErrInvalidJob, NonceOffset)
	}

	seed, err := hex.DecodeString(w.SeedHash)
	if err != nil || len(seed) != 32 {
		return Job{}, fmt.Errorf("%w: seed_hash %q", ErrInvalidJob, w.SeedHash)
	}

	target, err := parseTarget(w.Target)
	if err != nil {
		return Job{}, err
	}

	job := Job{
		ID:       w.JobID,
		Blob:     blob,
		Height:   w.Height,
		Target:   target,
		Nicehash: nicehash,
	}
	copy(job.SeedHash[:], seed)
	return job, nil
}

// Timestamp is the block timestamp in the job's blob, in Unix seconds. It is
// part of the work: a pool can't change it without changing what is hashed.
func (j Job) Timestamp() uint64 {
	ts, _, err := header(j.Blob)
	if err != nil {
		return 0
	}
	return ts
}

// header walks the block header at the start of a hashing blob: major and
// minor version and timestamp as varints, then the 32-byte previous block
// hash. It returns the timestamp and where the nonce starts.
func header(blob []byte) (timestamp uint64, nonce int, err error) {
	off := 0
	for range 3 {
		v, n := binary.Uvarint(blob[off:])
		if n <= 0 {
			return 0, 0, errors.New("bad varint")
		}
		timestamp = v
		off += n
	}
	return timestamp, off + 32, nil
}

// parseTarget reads the pool's share target. Four bytes are the compact form
// that xmrig expands, eight bytes are the target itself. Both are little endian.
func parseTarget(s string) (uint64, error) {
	raw, err := hex.DecodeString(s)
	if err != nil {
		return 0, fmt.Errorf("%w: target %q", ErrInvalidJob, s)
	}

	switch len(raw) {
	case 4:
		compact := uint64(binary.LittleEndian.Uint32(raw))
		if compact == 0 {
			return 0, fmt.Errorf("%w: zero target", ErrInvalidJob)
		}
		return ^uint64(0) / (0xFFFFFFFF / compact), nil
	case 8:
		target := binary.LittleEndian.Uint64(raw)
		if target == 0 {
			return 0, fmt.Errorf("%w: zero target", ErrInvalidJob)
		}
		return target, nil
	default:
		return 0, fmt.Errorf("%w: target %q", ErrInvalidJob, s)
	}
}
