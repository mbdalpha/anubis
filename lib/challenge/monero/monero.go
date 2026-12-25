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
	ErrNotConfigured    = errors.New("monero: the policy has no monero block")
	ErrNoAssignment     = errors.New("monero: no mining work was issued for this challenge")
	ErrWrongSlot        = errors.New("monero: the nonce is outside the range this visitor was given")
	ErrLowDifficulty    = errors.New("monero: the share is below the difficulty")
	ErrForgedHash       = errors.New("monero: the hash does not match the work")
	ErrWrongRule        = errors.New("monero: this challenge was issued for another part of the site")
	ErrNoCheckedShare   = errors.New("monero: no mined share for this challenge passed the check")
	errNoJob            = errors.New("monero: the pool has no current job")
	errCacheNotReady    = errors.New("monero: the RandomX cache for this job is still being built")
	errSlotsUsed        = errors.New("monero: no free nonce range in the pool's current template")
	errStaleWork        = errors.New("monero: the timestamp in the pool's current template is too far from the server's clock")
	errTooManyTemplates = errors.New("monero: too many recent templates to count nonce ranges for")
	errFramed           = errors.New("monero: the browser is loading the page into a frame")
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

// Impl owns every pool session, the nonce ranges and the RandomX verifier for
// the process. Pool settings arrive with each request, so several Servers in
// one process with the same pool share one session, and Servers with
// different pools don't interfere.
type Impl struct {
	// ctx bounds the pool sessions. It never ends outside of tests.
	ctx      context.Context
	verifier *verifier
	ranges   *ranges
	sha256   *proofofwork.Impl

	mu    sync.Mutex
	pools map[poolKey]*stratum.Client
	// checking holds the challenges whose share is being checked. Each
	// channel closes when its check ends.
	checking map[string]chan struct{}
	// checks has one entry per share check in progress.
	checks chan struct{}
}

func newImpl(ctx context.Context, v *verifier) *Impl {
	return &Impl{
		ctx:      ctx,
		verifier: v,
		ranges:   newRanges(),
		sha256:   &proofofwork.Impl{Algorithm: config.MoneroAlgorithm + "-sha256"},
		pools:    map[poolKey]*stratum.Client{},
		checking: map[string]chan struct{}{},
		checks:   make(chan struct{}, maxChecks),
	}
}

// poolKey is the part of the configuration that identifies a pool session.
type poolKey struct {
	addr, wallet, password string
	tls                    bool
}

func (i *Impl) pool(cfg *config.Monero) *stratum.Client {
	key := poolKey{addr: cfg.Pool, wallet: cfg.Wallet, password: cfg.Password, tls: cfg.TLS}

	i.mu.Lock()
	defer i.mu.Unlock()

	if p, ok := i.pools[key]; ok {
		return p
	}

	p := stratum.New(stratum.Config{
		Addr:     cfg.Pool,
		TLS:      cfg.TLS,
		Login:    cfg.Wallet,
		Password: cfg.Password,
		Agent:    "anubis/" + anubis.Version,
		OnJob:    func(job stratum.Job) { i.verifier.prepare(job.SeedHash) },
	}, slog.With("subsystem", "anubis", "challenge", config.MoneroAlgorithm))
	go p.Run(i.ctx)
	i.pools[key] = p
	return p
}

// assignment is the work handed to one visitor, stored under the challenge
// ID for as long as the challenge lives. The nonce's upper bytes in Blob are
// the visitor's slot.
type assignment struct {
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

	job, ok := i.pool(in.Monero).Current()
	if !ok {
		return miningWork{}, errNoJob
	}
	if !i.verifier.ready(job.SeedHash) {
		return miningWork{}, errCacheNotReady
	}
	blob, err := i.ranges.claim(job, time.Now())
	if err != nil {
		return miningWork{}, err
	}

	a := assignment{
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
		return i.validateShare(r.Context(), in)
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

// validateShare passes a challenge whose share CheckSharePath found valid,
// without hashing again.
func (i *Impl) validateShare(ctx context.Context, in *chall.ValidateInput) error {
	checked, err := checkedShares(in.Store).Get(ctx, in.Challenge.ID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return failed(ErrNoCheckedShare)
	case err != nil:
		return chall.NewError("validate", "can't load the share check", err)
	case checked.Result != resultSuccess:
		return failed(ErrNoCheckedShare)
	}
	return nil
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
