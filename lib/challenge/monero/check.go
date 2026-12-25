package monero

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/internal"
	chall "github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/store"
)

// CheckSharePath is where the challenge page sends a mined share. Checking a
// share doesn't pass the challenge: the page then passes it at
// pass-challenge, as every other method does, and Validate reads the result.
const CheckSharePath = anubis.APIPrefix + "monero/check-share"

const (
	checkedPrefix = "monero:checked:"
	// maxCheckBody bounds a share check. A share is four short form fields.
	maxCheckBody = 1 << 10
	// checkTimeout bounds a share check, waiting for a hashing slot included.
	checkTimeout = verifyTimeout + 5*time.Second
	// bodyTimeout bounds how long a client may take to send its share.
	bodyTimeout = 5 * time.Second
	// maxChecks bounds the share checks in progress, including those that wait
	// for another check of the same challenge.
	maxChecks = 256
)

// result is what checking a share found, as the page sees it.
type result string

const (
	resultSuccess result = "success"
	// resultRejected means the share is not valid work for the challenge.
	resultRejected result = "rejected"
	// resultUnavailable means the share could not be checked.
	resultUnavailable result = "unavailable"
)

// checkedShare is the stored result of a challenge's share check. It lives
// as long as the challenge.
type checkedShare struct {
	Result result `json:"result"`
}

func checkedShares(st store.Interface) *store.JSON[checkedShare] {
	return &store.JSON[checkedShare]{Underlying: st, Prefix: checkedPrefix}
}

// Start opens the pool session for cfg before the first challenge, so that
// the RandomX cache is built by the time visitors arrive, and returns the
// handler for CheckSharePath.
func Start(lg *slog.Logger, cfg *config.Monero, st store.Interface) http.Handler {
	impl.pool(cfg)
	return impl.shareChecker(lg, cfg, st)
}

// shareChecker answers a share check with the result as JSON. It doesn't
// evaluate the policy, spend the challenge or set a cookie.
func (i *Impl) shareChecker(lg *slog.Logger, cfg *config.Monero, st store.Interface) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxCheckBody)
		// The deadline covers only the form, because a check can take longer.
		// It stays in place when the form doesn't arrive, or the server would
		// wait for the rest of it before it answers. Writers that don't support
		// deadlines keep the server's own.
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(bodyTimeout))
		if err := r.ParseForm(); err != nil {
			status := http.StatusBadRequest
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				status = http.StatusRequestEntityTooLarge
			}
			http.Error(w, http.StatusText(status), status)
			return
		}
		_ = rc.SetReadDeadline(time.Time{})
		id := r.PostFormValue("id")
		share, err := parseShare(r)
		if id == "" || err != nil {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		select {
		case i.checks <- struct{}{}:
			defer func() { <-i.checks }()
		default:
			http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
			return
		}

		// The check finishes and stores its result even if the page goes
		// away, so that the page can ask again.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), checkTimeout)
		defer cancel()
		lg := internal.GetRequestLogger(lg, r)
		res, err := i.checkShare(ctx, lg, cfg, st, id, share)
		switch res {
		case resultUnavailable:
			lg.WarnContext(ctx, "a mined share could not be checked, the challenge stays open", "err", err)
		case resultRejected:
			lg.DebugContext(ctx, "a mined share was rejected, the challenge stays open", "reason", err)
		}

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(checkedShare{Result: res}); err != nil {
			lg.DebugContext(ctx, "can't write the share check result", "err", err)
		}
	})
}

// checkShare checks share against the mining work of challenge id. Each
// challenge is checked once in this process: the result is stored, and
// asking again returns it. The error says why a share was not a success.
func (i *Impl) checkShare(ctx context.Context, lg *slog.Logger, cfg *config.Monero, st store.Interface, id string, share shareProof) (result, error) {
	release, err := i.own(ctx, id)
	if err != nil {
		return resultUnavailable, err
	}
	defer release()

	checked := checkedShares(st)
	prev, err := checked.Get(ctx, id)
	switch {
	case err == nil:
		return prev.Result, nil
	case !errors.Is(err, store.ErrNotFound):
		return resultUnavailable, fmt.Errorf("can't load the share check: %w", err)
	}

	works := assignments(st)
	a, err := works.Get(ctx, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return resultRejected, ErrNoAssignment
	case err != nil:
		return resultUnavailable, fmt.Errorf("can't load mining work: %w", err)
	}
	// Each challenge's work gets one hash, so a forged share costs the server
	// at most one RandomX computation per challenge.
	if err := works.Delete(ctx, id); err != nil {
		return resultUnavailable, fmt.Errorf("can't load mining work: %w", err)
	}

	res, reason := i.judge(ctx, lg, cfg, a, share)
	if err := checked.Set(ctx, id, checkedShare{Result: res}, assignmentTTL); err != nil {
		return resultUnavailable, fmt.Errorf("can't store the share check: %w", err)
	}
	return res, reason
}

// own makes the caller the only one checking a share for challenge id in this
// process. Another request for the same challenge, such as the page asking
// again after a lost reply, waits for the first and then reads its result.
func (i *Impl) own(ctx context.Context, id string) (release func(), err error) {
	for {
		i.mu.Lock()
		busy, taken := i.checking[id]
		if !taken {
			done := make(chan struct{})
			i.checking[id] = done
			i.mu.Unlock()
			return func() {
				i.mu.Lock()
				delete(i.checking, id)
				i.mu.Unlock()
				close(done)
			}, nil
		}
		i.mu.Unlock()

		select {
		case <-busy:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// judge decides whether share is valid work for a, with at most one RandomX
// hash, and sends it to the pool when it meets the pool's target.
func (i *Impl) judge(ctx context.Context, lg *slog.Logger, cfg *config.Monero, a assignment, share shareProof) (result, error) {
	if share.nonce[2] != a.Blob[stratum.NonceOffset+2] || share.nonce[3] != a.Blob[stratum.NonceOffset+3] {
		return resultRejected, ErrWrongSlot
	}

	// Checking the claimed hash first is free and turns away lazy forgeries
	// before any RandomX work. The recomputed hash must then match it.
	if !meetsDifficulty(share.hash, a.Difficulty) {
		return resultRejected, ErrLowDifficulty
	}

	input := slices.Clone(a.Blob)
	copy(input[stratum.NonceOffset:], share.nonce[:])

	hashCtx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()
	got, err := i.verifier.hash(hashCtx, a.Seed, input)
	if err != nil {
		// The verifier fails only before it hashes: too many shares waiting,
		// no free slot in time, or the seed's cache gone.
		return resultUnavailable, err
	}
	if got != share.hash {
		return resultRejected, ErrForgedHash
	}

	lg.DebugContext(ctx, "challenge took", "elapsedTime", share.elapsed)
	chall.TimeTaken.WithLabelValues(config.MoneroAlgorithm).Observe(share.elapsed)

	if meetsTarget(got, a.Target) {
		// A stale job still lets the visitor in, the share just isn't sent.
		err := i.pool(cfg).Submit(a.Seed, input, got)
		lg.DebugContext(ctx, "share meets the pool target", "work", workID(a.Seed, a.Blob), "submitErr", err)
	}

	return resultSuccess, nil
}
