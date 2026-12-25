// Package monero is a challenge method that asks visitors whether they will
// mine Monero for the site owner. Visitors who agree solve a RandomX
// proof of work on the pool's current job. Everyone else, and everyone while
// the pool is unavailable, gets the ordinary SHA-256 proof of work.
package monero

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TecharoHQ/anubis"
	chall "github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum"
	"github.com/TecharoHQ/anubis/lib/challenge/proofofwork"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/localization"
	"github.com/TecharoHQ/anubis/lib/store"
	"github.com/a-h/templ"
)

//go:generate go tool github.com/a-h/templ/cmd/templ generate --log-level=error

var (
	ErrNotConfigured = errors.New("monero: the policy has no monero block")
	ErrNoAssignment  = errors.New("monero: no mining work was issued for this challenge")
	ErrWrongSlot     = errors.New("monero: the nonce is outside the range this visitor was given")
	ErrLowDifficulty = errors.New("monero: the share is below the difficulty")
	ErrForgedHash    = errors.New("monero: the hash does not match the work")
	ErrWrongRule     = errors.New("monero: this challenge was issued for another part of the site")
	errNoJob         = errors.New("monero: the pool has no current job")
	errCacheNotReady = errors.New("monero: the RandomX cache for this job is still being built")
	errSlotsUsed     = errors.New("monero: no free nonce range in the pool's current job")
	errFramed        = errors.New("monero: the browser is loading the page into a frame")
)

const (
	assignmentPrefix = "monero:assignment:"
	// assignmentTTL matches the lifetime of a challenge.
	assignmentTTL = 30 * time.Minute
	verifyTimeout = 10 * time.Second

	proofShare  = "share"
	proofSHA256 = "sha256"
)

// hashers is how many shares are checked at once. Up to eight per hasher may
// wait, about 160 ms of work at the 20 ms per hash that BenchmarkVerifierHash
// measures.
var (
	hashers = min(4, runtime.GOMAXPROCS(0))
	impl    = newImpl(context.Background(), newVerifier(2, hashers, 8*hashers))
)

func init() {
	chall.Register(config.MoneroAlgorithm, impl)
}

// Start opens the pool session for cfg before the first challenge, so that
// the RandomX cache is built by the time visitors arrive. Issue and Validate
// open it on first use otherwise.
func Start(cfg *config.Monero) {
	impl.pool(cfg)
}

// Impl owns every pool session and the RandomX verifier for the process.
// Pool settings arrive with each request, so several Servers in one process
// with the same pool share one session, and Servers with different pools
// don't interfere.
type Impl struct {
	// ctx bounds the pool sessions. It never ends outside of tests.
	ctx      context.Context
	verifier *verifier
	sha256   *proofofwork.Impl

	mu    sync.Mutex
	pools map[poolKey]*pool
}

func newImpl(ctx context.Context, v *verifier) *Impl {
	return &Impl{
		ctx:      ctx,
		verifier: v,
		sha256:   &proofofwork.Impl{Algorithm: config.MoneroAlgorithm + "-sha256"},
		pools:    map[poolKey]*pool{},
	}
}

// poolKey is the part of the configuration that identifies a pool session.
type poolKey struct {
	addr, wallet, password string
	tls                    bool
}

type pool struct {
	client *stratum.Client

	mu       sync.Mutex
	slotJob  string
	nextSlot int
}

func (i *Impl) pool(cfg *config.Monero) *pool {
	key := poolKey{addr: cfg.Pool, wallet: cfg.Wallet, password: cfg.Password, tls: cfg.TLS}

	i.mu.Lock()
	defer i.mu.Unlock()

	if p, ok := i.pools[key]; ok {
		return p
	}

	p := &pool{client: stratum.New(stratum.Config{
		Addr:     cfg.Pool,
		TLS:      cfg.TLS,
		Login:    cfg.Wallet,
		Password: cfg.Password,
		Agent:    "anubis/" + anubis.Version,
		OnJob:    func(job stratum.Job) { i.verifier.prepare(job.SeedHash) },
	}, slog.With("subsystem", "anubis", "challenge", config.MoneroAlgorithm))}
	go p.client.Run(i.ctx)
	i.pools[key] = p
	return p
}

// claimSlot hands out the next nonce range of job: a copy of its blob with
// the nonce's upper 16 bits set, or only bit 16 to 23 when the pool reserves
// the top byte. The visitor searches the lower 16 bits. Only the pool's
// current job hands out ranges, so a request that read an older job can't
// restart the count of the current one.
func (p *pool) claimSlot(job stratum.Job) ([]byte, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if current, ok := p.client.Current(); !ok || current.ID != job.ID {
		return nil, false
	}
	if job.ID != p.slotJob {
		p.slotJob = job.ID
		p.nextSlot = 0
	}
	limit := 1 << 16
	if job.Nicehash {
		limit = 1 << 8
	}
	if p.nextSlot >= limit {
		return nil, false
	}
	slot := p.nextSlot
	p.nextSlot++

	blob := slices.Clone(job.Blob)
	blob[stratum.NonceOffset+2] = byte(slot)
	if !job.Nicehash {
		blob[stratum.NonceOffset+3] = byte(slot >> 8)
	}
	return blob, true
}

// assignment is the work handed to one visitor, stored under the challenge
// ID for as long as the challenge lives. The nonce's upper bytes in Blob are
// the visitor's slot.
type assignment struct {
	JobID      string   `json:"jobID"`
	Blob       []byte   `json:"blob"`
	Seed       [32]byte `json:"seed"`
	Target     uint64   `json:"target"`
	Difficulty int      `json:"difficulty"`
}

func assignments(st store.Interface) *store.JSON[assignment] {
	return &store.JSON[assignment]{Underlying: st, Prefix: assignmentPrefix}
}

// pageData is what the challenge page's script needs. Mining is nil when the
// visitor only gets the SHA-256 challenge.
type pageData struct {
	Mining           *miningWork       `json:"mining"`
	SHA256Difficulty int               `json:"sha256Difficulty"`
	Strings          map[string]string `json:"strings"`
}

type miningWork struct {
	Blob       string `json:"blob"`
	Seed       string `json:"seed"`
	Difficulty int    `json:"difficulty"`
}

func (i *Impl) Setup(mux *http.ServeMux) error { return nil }

func (i *Impl) Issue(w http.ResponseWriter, r *http.Request, lg *slog.Logger, in *chall.IssueInput) (templ.Component, error) {
	if err := in.Valid(); err != nil {
		return nil, err
	}
	if in.Monero == nil {
		return nil, ErrNotConfigured
	}

	// Workers can share one RandomX cache only in a cross-origin isolated
	// page. credentialless still loads cross-origin images, such as one in an
	// impressum footer. Browsers without it mine with a single worker.
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Cross-Origin-Embedder-Policy", "credentialless")

	loc := localization.GetLocalizer(r)
	data := pageData{
		SHA256Difficulty: in.Monero.SHA256Difficulty(),
		Strings:          scriptStrings(loc),
	}

	work, err := i.assign(r, in)
	if err != nil {
		lg.DebugContext(r.Context(), "issuing the SHA-256 challenge instead of mining", "reason", err)
		return page(loc, data, 0), nil
	}
	data.Mining = &work
	return page(loc, data, estimateSeconds(work.Difficulty)), nil
}

func (i *Impl) assign(r *http.Request, in *chall.IssueInput) (miningWork, error) {
	// A page that frames the challenge could hide the disclosure and trick a
	// click. The page script checks for a frame too, for browsers that don't
	// send Sec-Fetch-Dest.
	switch r.Header.Get("Sec-Fetch-Dest") {
	case "iframe", "frame", "embed", "object", "fencedframe":
		return miningWork{}, errFramed
	}

	p := i.pool(in.Monero)

	job, ok := p.client.Current()
	if !ok {
		return miningWork{}, errNoJob
	}
	if !i.verifier.ready(job.SeedHash) {
		return miningWork{}, errCacheNotReady
	}
	blob, ok := p.claimSlot(job)
	if !ok {
		return miningWork{}, errSlotsUsed
	}

	a := assignment{
		JobID:      job.ID,
		Blob:       blob,
		Seed:       job.SeedHash,
		Target:     job.Target,
		Difficulty: in.Rule.Challenge.Difficulty,
	}
	if err := assignments(in.Store).Set(r.Context(), in.Challenge.ID, a, assignmentTTL); err != nil {
		return miningWork{}, fmt.Errorf("can't store assignment: %w", err)
	}

	return miningWork{
		Blob:       hex.EncodeToString(blob),
		Seed:       hex.EncodeToString(job.SeedHash[:]),
		Difficulty: a.Difficulty,
	}, nil
}

func (i *Impl) Validate(r *http.Request, lg *slog.Logger, in *chall.ValidateInput) error {
	if err := in.Valid(); err != nil {
		return chall.NewError("validate", "invalid input", err)
	}
	if in.Monero == nil {
		return chall.NewError("validate", "monero is not configured", ErrNotConfigured)
	}
	// A proof only counts for the rule that issued its challenge.
	if in.Challenge.PolicyRuleHash != in.Rule.Hash() {
		return failed(ErrWrongRule)
	}

	switch r.FormValue("proof") {
	case proofSHA256:
		return i.validateSHA256(r, lg, in)
	case proofShare:
		share, err := parseShare(r)
		if err != nil {
			return chall.NewError("validate", "invalid response", err)
		}
		return i.validateShare(r, lg, in, share)
	default:
		return chall.NewError("validate", "invalid response", fmt.Errorf("%w: proof must be %q or %q", chall.ErrInvalidFormat, proofShare, proofSHA256))
	}
}

// validateSHA256 checks the ordinary proof of work at the fallback
// difficulty, for visitors who declined or never got mining work.
func (i *Impl) validateSHA256(r *http.Request, lg *slog.Logger, in *chall.ValidateInput) error {
	rules := *in.Rule.Challenge
	rules.Difficulty = in.Monero.SHA256Difficulty()
	rule := *in.Rule
	rule.Challenge = &rules

	return i.sha256.Validate(r, lg, &chall.ValidateInput{
		Rule:      &rule,
		Challenge: in.Challenge,
		Store:     in.Store,
		Monero:    in.Monero,
	})
}

func (i *Impl) validateShare(r *http.Request, lg *slog.Logger, in *chall.ValidateInput, share shareProof) error {
	ctx := r.Context()
	st := assignments(in.Store)

	a, err := st.Get(ctx, in.Challenge.ID)
	if errors.Is(err, store.ErrNotFound) {
		return failed(ErrNoAssignment)
	}
	if err != nil {
		return chall.NewError("validate", "can't load mining work", err)
	}

	// Each assignment gets one hash, so a forged share costs the server at
	// most one RandomX computation per challenge.
	if err := st.Delete(ctx, in.Challenge.ID); err != nil {
		return chall.NewError("validate", "can't load mining work", err)
	}

	if share.nonce[2] != a.Blob[stratum.NonceOffset+2] || share.nonce[3] != a.Blob[stratum.NonceOffset+3] {
		return failed(ErrWrongSlot)
	}

	// Checking the claimed hash first is free and turns away lazy forgeries
	// before any RandomX work. The recomputed hash must then match it.
	if !meetsDifficulty(share.hash, a.Difficulty) {
		return failed(ErrLowDifficulty)
	}

	input := slices.Clone(a.Blob)
	copy(input[stratum.NonceOffset:], share.nonce[:])

	hashCtx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	got, err := i.verifier.hash(hashCtx, a.Seed, input)
	if err != nil {
		return unavailable(err)
	}
	if got != share.hash {
		return failed(ErrForgedHash)
	}

	lg.DebugContext(ctx, "challenge took", "elapsedTime", share.elapsed)
	chall.TimeTaken.WithLabelValues(config.MoneroAlgorithm).Observe(share.elapsed)

	if meetsTarget(got, a.Target) {
		// A stale job still lets the visitor in, the share just isn't sent.
		err := i.pool(in.Monero).client.Submit(a.JobID, share.nonce, got)
		lg.DebugContext(ctx, "share meets the pool target", "work", workID(a.Seed, a.Blob), "submitErr", err)
	}

	return nil
}

// unavailable reports a share that was not checked because the verifier failed
// before hashing: too many shares waiting, no free slot in time, or the seed's
// cache gone. PassChallenge answers 503 and leaves the challenge unspent, so the
// page can pass it with the standard check.
func unavailable(err error) error {
	e := chall.NewError("validate", "the mined result can't be checked right now", fmt.Errorf("%w: %w", chall.ErrUnavailable, err))
	e.StatusCode = http.StatusServiceUnavailable
	return e
}

// failed rejects a share. PassChallenge shows the visitor the reason.
func failed(reason error) error {
	return chall.NewError("validate", strings.TrimPrefix(reason.Error(), "monero: "), fmt.Errorf("%w: %w", chall.ErrFailed, reason))
}

// shareProof is a visitor's mined result, parsed once from the form.
type shareProof struct {
	nonce   [4]byte
	hash    [32]byte
	elapsed float64
}

func parseShare(r *http.Request) (shareProof, error) {
	var s shareProof
	if err := decodeHexField(r, "nonce", s.nonce[:]); err != nil {
		return s, err
	}
	if err := decodeHexField(r, "hash", s.hash[:]); err != nil {
		return s, err
	}

	raw := r.FormValue("elapsedTime")
	if raw == "" {
		return s, fmt.Errorf("%w elapsedTime", chall.ErrMissingField)
	}
	elapsed, err := chall.ParseElapsedTime(raw)
	if err != nil {
		return s, fmt.Errorf("%w: elapsedTime: %w", chall.ErrInvalidFormat, err)
	}
	s.elapsed = elapsed
	return s, nil
}

func decodeHexField(r *http.Request, name string, dst []byte) error {
	v := r.FormValue(name)
	if v == "" {
		return fmt.Errorf("%w %s", chall.ErrMissingField, name)
	}
	if len(v) != hex.EncodedLen(len(dst)) {
		return fmt.Errorf("%w: %s must be %d hex characters", chall.ErrInvalidFormat, name, hex.EncodedLen(len(dst)))
	}
	if _, err := hex.Decode(dst, []byte(v)); err != nil {
		return fmt.Errorf("%w: %s: %w", chall.ErrInvalidFormat, name, err)
	}
	return nil
}
