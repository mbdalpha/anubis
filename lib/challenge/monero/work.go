package monero

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sync"
	"time"

	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum"
)

const (
	// workWindow is how far a template's timestamp may be from the server's
	// clock for its work to be handed out. Monero refuses blocks whose
	// timestamp is more than two hours ahead.
	workWindow = 2 * time.Hour
	// maxTemplates bounds the templates whose ranges are counted at once.
	maxTemplates = 4096
)

// ranges hands out nonce ranges so that no two challenges in this process get
// the same hashing input, whatever job IDs, templates, sessions or seeds the
// pools use.
//
// Ranges are counted per template, the work in a job whatever its ID. A count
// is kept for as long as its template can be handed out at all: only while
// the timestamp in the template's blob, which is part of the work, is within
// workWindow of the newest clock reading. A template that comes back after
// that is refused, so dropping its count never lets a range repeat.
type ranges struct {
	mu        sync.Mutex
	templates map[[32]byte]*template
	// newest is the latest clock reading, in Unix seconds. A clock that steps
	// back can't bring a dropped template back.
	newest int64
}

// template counts the ranges handed out for one template.
type template struct {
	timestamp int64
	nicehash  bool
	next      int
}

func newRanges() *ranges {
	return &ranges{templates: map[[32]byte]*template{}}
}

// claim hands out the next nonce range of job's template: a copy of its blob
// with the nonce's upper 16 bits set, or only bits 16 to 23 when the pool
// reserves the top byte. The visitor searches the lower 16 bits.
func (rs *ranges) claim(job stratum.Job, now time.Time) ([]byte, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()

	rs.newest = max(rs.newest, now.Unix())
	window := int64(workWindow / time.Second)
	ts := job.Timestamp()
	if ts > uint64(rs.newest+window) || int64(ts) < rs.newest-window {
		return nil, errStaleWork
	}

	key := templateKey(job.SeedHash, job.Blob)
	t, ok := rs.templates[key]
	if !ok {
		rs.dropOld(window)
		if len(rs.templates) >= maxTemplates {
			return nil, errTooManyTemplates
		}
		t = &template{timestamp: int64(ts), nicehash: job.Nicehash}
		rs.templates[key] = t
	}

	limit := 1 << 16
	if job.Nicehash {
		limit = 1 << 8
	}
	// Ranges of the two layouts could collide, so a template keeps the
	// layout it was first handed out with.
	if t.nicehash != job.Nicehash || t.next >= limit {
		return nil, errSlotsUsed
	}
	slot := t.next
	t.next++

	blob := slices.Clone(job.Blob)
	blob[stratum.NonceOffset+2] = byte(slot)
	if !job.Nicehash {
		blob[stratum.NonceOffset+3] = byte(slot >> 8)
	}
	return blob, nil
}

// dropOld forgets the templates that can no longer be handed out.
func (rs *ranges) dropOld(window int64) {
	for key, t := range rs.templates {
		if t.timestamp < rs.newest-window {
			delete(rs.templates, key)
		}
	}
}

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
