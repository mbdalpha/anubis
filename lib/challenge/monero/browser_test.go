package monero_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/lib"
	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum/stratumtest"
	"github.com/TecharoHQ/anubis/lib/config"
)

// browserRun is what testdata/browser.mjs reports for one visit.
type browserRun struct {
	Choice              string   `json:"choice"`
	CrossOriginIsolated bool     `json:"crossOriginIsolated"`
	RandomXBeforeChoice []string `json:"randomxBeforeChoice"`
	RandomXAfterChoice  []string `json:"randomxAfterChoice"`
	Buttons             []struct {
		Width      float64 `json:"width"`
		Height     float64 `json:"height"`
		FontWeight string  `json:"fontWeight"`
		Background string  `json:"background"`
		Name       string  `json:"name"`
	} `json:"buttons"`
	StatusMessages []string `json:"statusMessages"`
	HashRate       float64  `json:"hashRate"`
	Workers        int      `json:"workers"`
	// MinerWorkers counts workers started after the choice (and before Stop).
	MinerWorkers           int    `json:"minerWorkers"`
	MinersClosedBeforePass bool   `json:"minersClosedBeforePass"`
	StopFocused            bool   `json:"stopFocused"`
	PassProof              string `json:"passProof"`
	SetupMs                int    `json:"setupMs"`
	MiningMs               int    `json:"miningMs"`
	FinalURL               string `json:"finalURL"`
	Body                   string `json:"body"`
}

// TestBrowser drives headless Chromium through the consent page three times:
// declining, agreeing, and agreeing then pressing Stop. It needs built web
// assets and Playwright's Chromium, so it only runs when ANUBIS_BROWSER_TEST
// is set.
func TestBrowser(t *testing.T) {
	if os.Getenv("ANUBIS_BROWSER_TEST") == "" {
		t.Skip("set ANUBIS_BROWSER_TEST=1 to run this test in a real browser")
	}

	pool := stratumtest.New(t)
	shares := pool.Serve(stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))

	pol, err := lib.LoadPoliciesOrDefault(t.Context(), "testdata/browser-policy.yaml", 4, "info", false)
	if err != nil {
		t.Fatal(err)
	}
	// The wallet never leaves this process: the fake pool takes any login. The
	// fallback check takes long enough (about a million hashes) that the Stop
	// visit can tell the page ended its miners before it moved on.
	pol.Monero = &config.Monero{Pool: pool.Addr(), Wallet: "fake-pool-login", FallbackDifficulty: new(5)}
	for i := range pol.Bots {
		pol.Bots[i].Challenge.Algorithm = config.MoneroAlgorithm
	}

	srv, err := lib.New(lib.Options{
		Next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "protected content")
		}),
		Policy:           pol,
		CookieExpiration: anubis.CookieDefaultExpirationTime,
		CookieSameSite:   http.SameSiteLaxMode,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Real-IP", "127.0.0.1")
		srv.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	// Give the pool session time to log in and build the RandomX cache, so
	// the first visit is offered mining.
	waitForMiningOffer(t, ts.URL+"/protected")

	cmd := exec.CommandContext(t.Context(), "node", "testdata/browser.mjs", ts.URL+"/protected")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("browser run failed: %v\n%s", err, out)
	}

	var runs []browserRun
	if err := json.Unmarshal(out, &runs); err != nil {
		t.Fatalf("can't read browser output: %v\n%s", err, out)
	}
	if len(runs) != 3 {
		t.Fatalf("want three runs, got %d", len(runs))
	}

	for _, run := range runs {
		t.Run(run.Choice, func(t *testing.T) {
			t.Logf("statuses: %q", run.StatusMessages)
			if len(run.RandomXBeforeChoice) != 0 {
				t.Errorf("RandomX assets were requested before the visitor chose: %v", run.RandomXBeforeChoice)
			}
			if !strings.Contains(run.Body, "protected content") {
				t.Errorf("did not reach the protected site, ended at %s with %q", run.FinalURL, run.Body)
			}
			if len(run.Buttons) != 2 {
				t.Fatalf("want two buttons, got %+v", run.Buttons)
			}
			a, b := run.Buttons[0], run.Buttons[1]
			if a.Width != b.Width || a.Height != b.Height || a.FontWeight != b.FontWeight || a.Background != b.Background {
				t.Errorf("the buttons are not equally prominent: %+v", run.Buttons)
			}
			if !run.CrossOriginIsolated {
				t.Error("the challenge page is not cross-origin isolated")
			}
		})
	}

	decline, agree, stop := runs[0], runs[1], runs[2]
	if len(decline.RandomXAfterChoice) != 0 {
		t.Errorf("declining still fetched RandomX assets: %v", decline.RandomXAfterChoice)
	}
	if decline.PassProof != "sha256" {
		t.Errorf("declining passed with proof %q, want sha256", decline.PassProof)
	}
	if len(agree.RandomXAfterChoice) == 0 {
		t.Error("agreeing never fetched the RandomX worker")
	}
	if agree.PassProof != "share" {
		t.Errorf("agreeing passed with proof %q, want share", agree.PassProof)
	}
	if agree.HashRate <= 0 {
		t.Error("no hash rate was reported while mining")
	}
	if agree.MinerWorkers != agree.Workers {
		t.Errorf("the page said %d workers but started %d", agree.Workers, agree.MinerWorkers)
	}

	if !stop.StopFocused {
		t.Error("the Stop button did not have focus while mining")
	}
	if stop.MinerWorkers == 0 || !stop.MinersClosedBeforePass {
		t.Errorf("pressing Stop did not end all %d mining workers before the page moved on", stop.MinerWorkers)
	}
	if !slices.ContainsFunc(stop.StatusMessages, func(s string) bool { return strings.HasPrefix(s, "Mining stopped.") }) {
		t.Errorf("the visitor was not told mining stopped: %q", stop.StatusMessages)
	}
	if stop.PassProof != "sha256" {
		t.Errorf("after Stop the visitor passed with proof %q, want sha256", stop.PassProof)
	}
	t.Logf("browser hash rate: %.1f H/s with %d workers, %d ms from agreeing to the first hash, %d ms to the last report", agree.HashRate, agree.Workers, agree.SetupMs, agree.MiningMs)

	select {
	case sub := <-shares:
		t.Logf("pool received share for job %s, nonce %s", sub.JobID, sub.Nonce)
	case <-time.After(5 * time.Second):
		t.Error("the agreeing visitor's share never reached the pool")
	}
}

func waitForMiningOffer(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(time.Minute)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if strings.Contains(string(body), `id="monero-agree"`) {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("the server never offered mining")
}
