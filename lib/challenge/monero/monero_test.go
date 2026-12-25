package monero

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	chall "github.com/TecharoHQ/anubis/lib/challenge"
	"github.com/TecharoHQ/anubis/lib/challenge/challengetest"
	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum"
	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum/stratumtest"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/localization"
	"github.com/TecharoHQ/anubis/lib/policy"
	"github.com/TecharoHQ/anubis/lib/store"
	"github.com/TecharoHQ/anubis/lib/store/memory"
)

const (
	testDifficulty   = 2
	testSHA256Level  = 1
	testWalletPrefix = "test-wallet"
)

// harness is one site whose policy mines for one fake pool.
type harness struct {
	t     *testing.T
	impl  *Impl
	cfg   *config.Monero
	store store.Interface
	pool  *stratumtest.Pool
	conn  *stratumtest.Conn
	// lg receives what Issue and Validate log. It discards by default.
	lg *slog.Logger
}

func newTestImpl(t *testing.T) *Impl {
	t.Helper()
	return newImpl(t.Context(), newTestVerifier(t, 2, 2))
}

// newHarness starts a pool session that logs in with job and waits until the
// site would hand out mining work for it.
func newHarness(t *testing.T, impl *Impl, job stratumtest.Job, extensions ...string) *harness {
	t.Helper()
	return newPoolHarness(t, impl, config.Monero{Wallet: testWalletPrefix}, job, extensions...)
}

// newPoolHarness is newHarness with the pool settings in cfg. It fills in the
// pool's address and the fallback difficulty.
func newPoolHarness(t *testing.T, impl *Impl, cfg config.Monero, job stratumtest.Job, extensions ...string) *harness {
	t.Helper()

	pool := stratumtest.New(t)
	cfg.Pool = pool.Addr()
	cfg.FallbackDifficulty = new(testSHA256Level)
	h := &harness{
		t:     t,
		impl:  impl,
		cfg:   &cfg,
		store: memory.New(t.Context()),
		pool:  pool,
		lg:    slog.New(slog.DiscardHandler),
	}

	client := h.client()
	h.conn = pool.Accept(t)
	h.conn.Login(t, job, extensions...)
	h.waitFor("the job to be ready to hand out", func() bool {
		cur, ok := client.Current()
		return ok && cur.ID == job.JobID && impl.verifier.ready(cur.SeedHash)
	})
	return h
}

func (h *harness) waitFor(what string, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(time.Minute)
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (h *harness) client() *stratum.Client {
	return h.impl.pool(h.cfg)
}

func (h *harness) logger() *slog.Logger {
	if h.lg == nil {
		return slog.New(slog.DiscardHandler)
	}
	return h.lg
}

func rule() *policy.Bot {
	return &policy.Bot{Challenge: &config.ChallengeRules{Algorithm: config.MoneroAlgorithm, Difficulty: testDifficulty}}
}

var pageDataRE = regexp.MustCompile(`(?s)<script[^>]*id="anubis_monero"[^>]*>(.*?)</script>`)

type issued struct {
	challenge *chall.Challenge
	html      string
	header    http.Header
	data      pageData
}

func (h *harness) issue() issued {
	h.t.Helper()
	return h.issueFor(httptest.NewRequest(http.MethodGet, "/", nil))
}

func (h *harness) issueFor(r *http.Request) issued {
	h.t.Helper()

	c := challengetest.New(h.t)
	c.Method = config.MoneroAlgorithm
	c.PolicyRuleHash = rule().Hash()

	w := httptest.NewRecorder()
	comp, err := h.impl.Issue(w, r, h.logger(), &chall.IssueInput{
		Rule:      rule(),
		Challenge: c,
		Store:     h.store,
		Monero:    h.cfg,
	})
	if err != nil {
		h.t.Fatal(err)
	}

	var sb strings.Builder
	if err := comp.Render(h.t.Context(), &sb); err != nil {
		h.t.Fatal(err)
	}

	m := pageDataRE.FindStringSubmatch(sb.String())
	if m == nil {
		h.t.Fatal("page has no anubis_monero data")
	}
	var data pageData
	if err := json.Unmarshal([]byte(m[1]), &data); err != nil {
		h.t.Fatal(err)
	}
	return issued{challenge: c, html: sb.String(), header: w.Header(), data: data}
}

// mine searches the visitor's nonce range like the browser does, for a hash
// that meets the difficulty (or, with meets false, one that doesn't).
func (h *harness) mine(work *miningWork, meets bool) (nonce, hash string) {
	h.t.Helper()
	if work == nil {
		h.t.Fatal("no mining work was issued")
	}

	blob, err := hex.DecodeString(work.Blob)
	if err != nil {
		h.t.Fatal(err)
	}
	var seed [32]byte
	if _, err := hex.Decode(seed[:], []byte(work.Seed)); err != nil {
		h.t.Fatal(err)
	}

	for low := range 1 << 16 {
		blob[stratum.NonceOffset] = byte(low)
		blob[stratum.NonceOffset+1] = byte(low >> 8)
		got, err := h.impl.verifier.hash(h.t.Context(), seed, blob)
		if err != nil {
			h.t.Fatal(err)
		}
		if meetsDifficulty(got, work.Difficulty) == meets {
			return hex.EncodeToString(blob[stratum.NonceOffset:stratum.NonceEnd]), hex.EncodeToString(got[:])
		}
	}
	h.t.Fatal("searched the whole nonce range")
	return "", ""
}

func (h *harness) validate(c *chall.Challenge, form map[string]string) error {
	h.t.Helper()

	q := url.Values{}
	for k, v := range form {
		q.Set(k, v)
	}
	r := httptest.NewRequest(http.MethodGet, "/?"+q.Encode(), nil)
	return h.impl.Validate(r, h.logger(), &chall.ValidateInput{
		Rule:      rule(),
		Challenge: c,
		Store:     h.store,
		Monero:    h.cfg,
	})
}

// check sends form to the share check for challenge c, as the page does.
func (h *harness) check(c *chall.Challenge, form map[string]string) (result, error) {
	h.t.Helper()
	q := url.Values{}
	for k, v := range form {
		q.Set(k, v)
	}
	share, err := parseShare(httptest.NewRequest(http.MethodPost, "/?"+q.Encode(), nil))
	if err != nil {
		return "", err
	}
	return h.impl.checkShare(h.t.Context(), h.logger(), h.cfg, h.store, c.ID, share)
}

// passWithShare does what an agreeing visitor's page does with a share: it
// checks the share, then passes the challenge with the result.
func (h *harness) passWithShare(c *chall.Challenge, nonce, hash string) error {
	h.t.Helper()
	if res, err := h.check(c, shareForm(nonce, hash)); res != resultSuccess {
		return fmt.Errorf("the share check found %q: %w", res, err)
	}
	return h.validate(c, passForm)
}

// passForm passes a challenge whose share was checked.
var passForm = map[string]string{"proof": proofShare}

func wantRejected(t *testing.T, res result, err, reason error) {
	t.Helper()
	if res != resultRejected || !errors.Is(err, reason) {
		t.Fatalf("want the share rejected because %v, got %q: %v", reason, res, err)
	}
}

func shareForm(nonce, hash string) map[string]string {
	return map[string]string{"proof": proofShare, "nonce": nonce, "hash": hash, "elapsedTime": "1234"}
}

// solveSHA256 solves the standard challenge the way web/js/worker/sha256.ts does.
func solveSHA256(c *chall.Challenge, difficulty int) map[string]string {
	prefix := strings.Repeat("0", difficulty)
	for nonce := 0; ; nonce++ {
		sum := sha256.Sum256([]byte(c.RandomData + strconv.Itoa(nonce)))
		if response := hex.EncodeToString(sum[:]); strings.HasPrefix(response, prefix) {
			return map[string]string{"proof": proofSHA256, "nonce": strconv.Itoa(nonce), "response": response, "elapsedTime": "1234"}
		}
	}
}

func wantFailed(t *testing.T, err, reason error) {
	t.Helper()
	if !errors.Is(err, chall.ErrFailed) || !errors.Is(err, reason) {
		t.Fatalf("want a failed challenge because %v, got: %v", reason, err)
	}
}

func TestImpl(t *testing.T) {
	impl := newTestImpl(t)

	t.Run("consent page", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
		got := h.issue()

		if got.data.Mining == nil {
			t.Fatal("no mining work on the page")
		}
		for _, want := range []string{`id="monero-agree"`, `id="monero-decline"`, "256 MB", "owner of this site"} {
			if !strings.Contains(got.html, want) {
				t.Errorf("page is missing %q", want)
			}
		}
		if strings.Contains(strings.ToLower(got.html), "randomx.mjs") {
			t.Error("the page itself references the RandomX worker")
		}
		if got.header.Get("Cross-Origin-Opener-Policy") != "same-origin" || got.header.Get("Cross-Origin-Embedder-Policy") != "credentialless" {
			t.Errorf("page is not cross-origin isolated: %v", got.header)
		}
		if got.data.SHA256Difficulty != testSHA256Level {
			t.Errorf("fallback difficulty is %d, want %d", got.data.SHA256Difficulty, testSHA256Level)
		}
	})

	t.Run("good share below the pool target is accepted and not submitted", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
		got := h.issue()

		nonce, hash := h.mine(got.data.Mining, true)
		if err := h.passWithShare(got.challenge, nonce, hash); err != nil {
			t.Fatal(err)
		}
		h.conn.ExpectSilence(t, 200*time.Millisecond)
	})

	t.Run("good share that meets the pool target is submitted", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
		got := h.issue()

		nonce, hash := h.mine(got.data.Mining, true)
		if err := h.passWithShare(got.challenge, nonce, hash); err != nil {
			t.Fatal(err)
		}
		sub := h.conn.ExpectSubmit(t)
		if sub.JobID != "1" || sub.Nonce != nonce || sub.Result != hash {
			t.Errorf("submitted %+v, want job 1, nonce %s, hash %s", sub, nonce, hash)
		}
	})

	t.Run("stale job lets the visitor in without submitting", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
		got := h.issue()

		next := stratumtest.NewJob("2", 0xaa, stratumtest.EasyTarget)
		next.Blob = stratumtest.Blob(0xab)
		h.conn.Notify(t, next)
		h.waitFor("job 2", func() bool {
			cur, ok := h.client().Current()
			return ok && cur.ID == "2"
		})

		nonce, hash := h.mine(got.data.Mining, true)
		if err := h.passWithShare(got.challenge, nonce, hash); err != nil {
			t.Fatal(err)
		}
		h.conn.ExpectSilence(t, 200*time.Millisecond)
	})

	t.Run("a share for work the pool sent again under a new job ID goes to that ID", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
		got := h.issue()

		h.conn.Notify(t, stratumtest.NewJob("2", 0xaa, stratumtest.EasyTarget))
		h.waitFor("job 2", func() bool {
			cur, ok := h.client().Current()
			return ok && cur.ID == "2"
		})

		nonce, hash := h.mine(got.data.Mining, true)
		if err := h.passWithShare(got.challenge, nonce, hash); err != nil {
			t.Fatal(err)
		}
		if sub := h.conn.ExpectSubmit(t); sub.JobID != "2" || sub.Nonce != nonce {
			t.Errorf("submitted %+v, want job 2 and nonce %s", sub, nonce)
		}
	})

	// After a reconnect the pool can reuse a job ID for other work. A share
	// for the old work still lets the visitor in, but must not go to the pool
	// under the reused ID.
	t.Run("a share is not sent to a new session that reuses its job ID", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
		got := h.issue()

		other := stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget)
		other.Blob = stratumtest.Blob(0xab)
		h.conn.Close()
		h.conn = h.pool.Accept(t)
		h.conn.Login(t, other)
		h.waitFor("the new session's job", func() bool {
			cur, ok := h.client().Current()
			return ok && hex.EncodeToString(cur.Blob) == other.Blob
		})

		nonce, hash := h.mine(got.data.Mining, true)
		if err := h.passWithShare(got.challenge, nonce, hash); err != nil {
			t.Fatal(err)
		}
		h.conn.ExpectSilence(t, 300*time.Millisecond)
	})

	// The page asks again when the reply to a check is lost. The answer is
	// the stored result, with no second hash and no second share to the pool.
	t.Run("asking again returns the stored result", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
		got := h.issue()

		nonce, hash := h.mine(got.data.Mining, true)
		for range 2 {
			if res, err := h.check(got.challenge, shareForm(nonce, hash)); res != resultSuccess {
				t.Fatalf("got %q: %v", res, err)
			}
		}
		h.conn.ExpectSubmit(t)
		h.conn.ExpectSilence(t, 300*time.Millisecond)
		if err := h.validate(got.challenge, passForm); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("share from another visitor's range is rejected", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
		first, second := h.issue(), h.issue()
		if first.data.Mining.Blob == second.data.Mining.Blob {
			t.Fatal("two visitors got the same nonce range")
		}

		nonce, hash := h.mine(first.data.Mining, true)
		res, err := h.check(second.challenge, shareForm(nonce, hash))
		wantRejected(t, res, err, ErrWrongSlot)
		wantFailed(t, h.validate(second.challenge, passForm), ErrNoCheckedShare)
	})

	t.Run("forged hash is rejected", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
		got := h.issue()

		nonce, _ := h.mine(got.data.Mining, false)
		forged := strings.Repeat("ab", 24) + strings.Repeat("00", 8) // meets any difficulty
		res, err := h.check(got.challenge, shareForm(nonce, forged))
		wantRejected(t, res, err, ErrForgedHash)
		wantFailed(t, h.validate(got.challenge, passForm), ErrNoCheckedShare)
	})

	t.Run("hash below the difficulty is rejected", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
		got := h.issue()

		nonce, hash := h.mine(got.data.Mining, false)
		res, err := h.check(got.challenge, shareForm(nonce, hash))
		wantRejected(t, res, err, ErrLowDifficulty)
	})

	t.Run("declining uses the standard check at the fallback difficulty", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
		got := h.issue()

		if err := h.validate(got.challenge, solveSHA256(got.challenge, testSHA256Level)); err != nil {
			t.Fatal(err)
		}

		// A response below the fallback difficulty fails.
		unsolved := h.issue()
		for nonce := 0; ; nonce++ {
			sum := sha256.Sum256([]byte(unsolved.challenge.RandomData + strconv.Itoa(nonce)))
			response := hex.EncodeToString(sum[:])
			if strings.HasPrefix(response, "0") {
				continue
			}
			form := map[string]string{"proof": proofSHA256, "nonce": strconv.Itoa(nonce), "response": response, "elapsedTime": "1"}
			if err := h.validate(unsolved.challenge, form); !errors.Is(err, chall.ErrFailed) {
				t.Fatalf("want a failed challenge, got %v", err)
			}
			break
		}
	})

	t.Run("pool down means the standard check only", func(t *testing.T) {
		pool := stratumtest.New(t)
		pool.Close()
		h := &harness{
			t:     t,
			impl:  impl,
			cfg:   &config.Monero{Pool: pool.Addr(), Wallet: testWalletPrefix, FallbackDifficulty: new(testSHA256Level)},
			store: memory.New(t.Context()),
		}

		got := h.issue()
		if got.data.Mining != nil {
			t.Fatal("mining work was issued without a pool")
		}
		if strings.Contains(got.html, `id="monero-agree"`) {
			t.Error("the page asks to mine without a pool")
		}

		res, err := h.check(got.challenge, shareForm("00000000", strings.Repeat("00", 32)))
		wantRejected(t, res, err, ErrNoAssignment)
		wantFailed(t, h.validate(got.challenge, passForm), ErrNoCheckedShare)
		if err := h.validate(got.challenge, solveSHA256(got.challenge, testSHA256Level)); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("all nonce ranges taken means the standard check", func(t *testing.T) {
		// The subtests share impl and so its ranges. This template is
		// nobody else's.
		job := stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget)
		job.Blob = stratumtest.Blob(0xac)
		h := newHarness(t, impl, job, "nicehash")

		blobs := map[string]bool{}
		for range 256 {
			got := h.issue()
			if got.data.Mining == nil {
				t.Fatal("ran out of nonce ranges early")
			}
			blob := mustHex(got.data.Mining.Blob)
			if blob[stratum.NonceOffset+3] != 0 {
				t.Fatal("the slot overwrote the byte that nicehash pools reserve")
			}
			blobs[got.data.Mining.Blob] = true
		}
		if len(blobs) != 256 {
			t.Errorf("got %d distinct ranges, want 256", len(blobs))
		}
		if got := h.issue(); got.data.Mining != nil {
			t.Error("issued a 257th nicehash range")
		}

		// The same template under a new job ID brings no new ranges. A new
		// template does.
		job.JobID = "2"
		h.conn.Notify(t, job)
		h.waitFor("job 2", func() bool {
			cur, ok := h.client().Current()
			return ok && cur.ID == "2"
		})
		if got := h.issue(); got.data.Mining != nil {
			t.Error("the template got new ranges under a new job ID")
		}
		job.JobID, job.Blob = "3", stratumtest.Blob(0xad)
		h.conn.Notify(t, job)
		h.waitFor("job 3", func() bool {
			cur, ok := h.client().Current()
			return ok && cur.ID == "3"
		})
		if got := h.issue(); got.data.Mining == nil {
			t.Error("no mining work for a new template")
		}
	})

	t.Run("malformed proofs are rejected", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
		got := h.issue()

		for _, tt := range []struct {
			name string
			form map[string]string
		}{
			{"no proof kind", map[string]string{"nonce": "00000000"}},
			{"unknown proof kind", map[string]string{"proof": "trust-me"}},
		} {
			t.Run(tt.name, func(t *testing.T) {
				if err := h.validate(got.challenge, tt.form); !errors.Is(err, chall.ErrInvalidFormat) {
					t.Fatalf("want %v, got %v", chall.ErrInvalidFormat, err)
				}
			})
		}

		for _, tt := range []struct {
			name string
			form map[string]string
			err  error
		}{
			{"short nonce", shareForm("000000", strings.Repeat("00", 32)), chall.ErrInvalidFormat},
			{"nonce not hex", shareForm("0000000g", strings.Repeat("00", 32)), chall.ErrInvalidFormat},
			{"short hash", shareForm("00000000", "00"), chall.ErrInvalidFormat},
			{"missing hash", map[string]string{"nonce": "00000000", "elapsedTime": "1"}, chall.ErrMissingField},
			{"bad elapsed time", map[string]string{"nonce": "00000000", "hash": strings.Repeat("00", 32), "elapsedTime": "NaN"}, chall.ErrInvalidFormat},
		} {
			t.Run("share check: "+tt.name, func(t *testing.T) {
				if _, err := h.check(got.challenge, tt.form); !errors.Is(err, tt.err) {
					t.Fatalf("want %v, got %v", tt.err, err)
				}
			})
		}

		// None of those used up the visitor's work.
		nonce, hash := h.mine(got.data.Mining, true)
		if err := h.passWithShare(got.challenge, nonce, hash); err != nil {
			t.Fatal(err)
		}
	})

	// A page that frames the challenge could hide the disclosure and trick a
	// click, so a framed challenge never offers mining.
	t.Run("a framed page gets the standard check", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))

		for _, tt := range []struct {
			dest   string
			mining bool
		}{
			{"document", true},
			{"iframe", false},
			{"frame", false},
			{"embed", false},
			{"object", false},
			{"fencedframe", false},
		} {
			t.Run(tt.dest, func(t *testing.T) {
				r := httptest.NewRequest(http.MethodGet, "/", nil)
				r.Header.Set("Sec-Fetch-Dest", tt.dest)
				got := h.issueFor(r)
				if (got.data.Mining != nil) != tt.mining {
					t.Errorf("mining offered: %v, want %v", got.data.Mining != nil, tt.mining)
				}
				if strings.Contains(got.html, `id="monero-agree"`) != tt.mining {
					t.Errorf("consent shown: %v, want %v", !tt.mining, tt.mining)
				}
			})
		}
	})

	t.Run("servers sharing a pool share one session and its ranges", func(t *testing.T) {
		h := newHarness(t, impl, stratumtest.NewJob("1", 0xaa, stratumtest.HardTarget))
		twin := &harness{t: t, impl: impl, cfg: &config.Monero{Pool: h.cfg.Pool, Wallet: h.cfg.Wallet, FallbackDifficulty: h.cfg.FallbackDifficulty}, store: h.store}

		a, b := h.issue(), twin.issue()
		if a.data.Mining == nil || b.data.Mining == nil {
			t.Fatal("no mining work")
		}
		if a.data.Mining.Blob == b.data.Mining.Blob {
			t.Error("two servers on one pool handed out the same range")
		}
	})
}

// A pool decides its job IDs and when to send which template. Whatever it
// does, two challenges never get the same hashing input, so a share that
// passed one challenge can't pass another.
func TestWorkIsNeverHandedOutTwice(t *testing.T) {
	impl := newTestImpl(t)
	template := func(id string) stratumtest.Job { return stratumtest.NewJob(id, 0xaa, stratumtest.HardTarget) }
	other := func(id string) stratumtest.Job {
		job := template(id)
		job.Blob = stratumtest.Blob(0xab)
		return job
	}
	waitForJob := func(h *harness, id string) {
		t.Helper()
		h.waitFor("job "+id, func() bool {
			cur, ok := h.client().Current()
			return ok && cur.ID == id
		})
	}

	for _, tt := range []struct {
		name string
		// then changes the pool's state after the first challenge and returns
		// the site that issues the second.
		then func(t *testing.T, h *harness) *harness
	}{
		{"the pool goes back to an earlier template under a new job ID", func(t *testing.T, h *harness) *harness {
			h.conn.Notify(t, other("2"))
			waitForJob(h, "2")
			h.conn.Notify(t, template("3"))
			waitForJob(h, "3")
			return h
		}},
		{"the pool sends the template again after a reconnect", func(t *testing.T, h *harness) *harness {
			h.conn.Close()
			h.conn = h.pool.Accept(t)
			h.conn.Login(t, template("7"))
			waitForJob(h, "7")
			return h
		}},
		{"another pool session gets the same template", func(t *testing.T, h *harness) *harness {
			twin := &harness{t: t, impl: impl, pool: h.pool, store: h.store, cfg: &config.Monero{
				Pool: h.cfg.Pool, Wallet: h.cfg.Wallet, Password: "another-worker", FallbackDifficulty: h.cfg.FallbackDifficulty,
			}}
			twin.client()
			twin.conn = h.pool.Accept(t)
			twin.conn.Login(t, template("1"))
			waitForJob(twin, "1")
			return twin
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t, impl, template("1"))
			first := h.issue()
			site := tt.then(t, h)
			second := site.issue()
			if second.data.Mining == nil {
				t.Fatal("no mining work for the second challenge")
			}
			if first.data.Mining.Blob == second.data.Mining.Blob {
				t.Error("two challenges got the same work")
			}

			nonce, hash := h.mine(first.data.Mining, true)
			if err := h.passWithShare(first.challenge, nonce, hash); err != nil {
				t.Fatal(err)
			}
			if err := site.passWithShare(second.challenge, nonce, hash); err == nil {
				t.Error("the first challenge's share passed the second challenge")
			}
		})
	}
}

// lockedBuffer collects log output from several goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A pool can repeat the wallet and password in anything it sends, such as a
// job ID. Nothing the method logs, at any level, may contain them.
func TestPoolStringsStayOutOfLogs(t *testing.T) {
	const wallet, password = "wallet-that-must-not-be-logged", "password-that-must-not-be-logged"

	var out lockedBuffer
	lg := slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	// The pool client logs through the default logger.
	prev := slog.Default()
	slog.SetDefault(lg)
	t.Cleanup(func() { slog.SetDefault(prev) })

	impl := newTestImpl(t)
	h := newPoolHarness(t, impl, config.Monero{Wallet: wallet, Password: password}, stratumtest.NewJob(wallet+"."+password, 0xaa, stratumtest.EasyTarget))
	h.lg = lg

	got := h.issue()
	nonce, hash := h.mine(got.data.Mining, true)
	if err := h.passWithShare(got.challenge, nonce, hash); err != nil {
		t.Fatal(err)
	}
	if sub := h.conn.ExpectSubmit(t); sub.JobID != wallet+"."+password {
		t.Fatalf("the share went to job %q", sub.JobID)
	}

	logs := out.String()
	if !strings.Contains(logs, "share meets the pool target") {
		t.Fatalf("the share was not logged:\n%s", logs)
	}
	for _, secret := range []string{wallet, password} {
		if strings.Contains(logs, secret) {
			t.Errorf("the logs contain %q:\n%s", secret, logs)
		}
	}
}

func TestIssueWithoutConfig(t *testing.T) {
	impl := newTestImpl(t)
	_, err := impl.Issue(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), slog.New(slog.DiscardHandler), &chall.IssueInput{
		Rule:      rule(),
		Challenge: challengetest.New(t),
		Store:     memory.New(t.Context()),
	})
	if !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("want ErrNotConfigured, got %v", err)
	}
}

// The monero strings exist only in English. Visitors who ask for another
// language, or sites that force one, must still read the consent text and not
// raw message IDs.
func TestConsentFallsBackToEnglish(t *testing.T) {
	forced := func(lang string) *localization.SimpleLocalizer {
		return &localization.SimpleLocalizer{Localizer: localization.NewLocalizationService().GetLocalizer(lang)}
	}
	fromHeader := func(lang string) *localization.SimpleLocalizer {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Accept-Language", lang)
		return localization.GetLocalizer(r)
	}

	for _, tt := range []struct {
		name string
		loc  *localization.SimpleLocalizer
	}{
		{"Accept-Language de", fromHeader("de")},
		{"Accept-Language ja", fromHeader("ja")},
		{"forced fr", forced("fr")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := pageData{Mining: &miningWork{Difficulty: testDifficulty}, Strings: scriptStrings(tt.loc)}
			var sb strings.Builder
			if err := page(tt.loc, data, 15).Render(t.Context(), &sb); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{"Mine Monero for this site?", "about 15 seconds", "phones, can take much longer", "Use the standard check"} {
				if !strings.Contains(sb.String(), want) {
					t.Errorf("page is missing %q", want)
				}
			}
			for key, msg := range data.Strings {
				if msg == key {
					t.Errorf("script string %s is not localized", key)
				}
			}
		})
	}
}

func TestEstimateSeconds(t *testing.T) {
	for _, tt := range []struct{ difficulty, want int }{
		{0, 5},
		{8, 20},
		{9, 40},
		{12, 295},
	} {
		t.Run(fmt.Sprint(tt.difficulty), func(t *testing.T) {
			if got := estimateSeconds(tt.difficulty); got != tt.want {
				t.Errorf("got %d, want %d", got, tt.want)
			}
		})
	}
}
