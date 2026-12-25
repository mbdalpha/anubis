package monero_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/lib"
	"github.com/TecharoHQ/anubis/lib/challenge/monero"
)

// browserRun is what testdata/browser.mjs reports for one visit.
type browserRun struct {
	CrossOriginIsolated bool     `json:"crossOriginIsolated"`
	RandomXBeforeChoice []string `json:"randomxBeforeChoice"`
	RandomXURLs         []string `json:"randomxURLs"`
	ScriptsWithRandomX  []string `json:"scriptsWithRandomX"`
	UnreadBodies        []string `json:"unreadBodies"`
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
	MinerWorkers             int  `json:"minerWorkers"`
	MinersClosedBeforePass   bool `json:"minersClosedBeforePass"`
	WorkersRunningAfterClose int  `json:"workersRunningAfterClose"`
	WorkersEndedMs           int  `json:"workersEndedMs"`
	StopFocused              bool `json:"stopFocused"`
	Passes                   []struct {
		Proof string `json:"proof"`
		Kind  string `json:"kind"`
	} `json:"passes"`
	// Checks counts share checks the page sent, and LostChecks those whose
	// reply never reached it.
	Checks                   int    `json:"checks"`
	LostChecks               int    `json:"lostChecks"`
	NavigationsWhileChecking int    `json:"navigationsWhileChecking"`
	FreshChallenge           bool   `json:"freshChallenge"`
	ExtensionWaited          bool   `json:"extensionWaited"`
	PassedBeforeExtension    bool   `json:"passedBeforeExtension"`
	PassedWithoutExtension   bool   `json:"passedWithoutExtension"`
	SetupMs                  int    `json:"setupMs"`
	MiningMs                 int    `json:"miningMs"`
	FinalURL                 string `json:"finalURL"`
	Body                     string `json:"body"`
	FrameBody                string `json:"frameBody"`
}

func (r browserRun) proofs() []string {
	var out []string
	for _, p := range r.Passes {
		out = append(out, p.Proof+"/"+p.Kind)
	}
	return out
}

const browserBots = `bots:
  - name: everyone
    path_regex: .*
    action: CHALLENGE
    challenge:
      algorithm: monero
      difficulty: 9
`

// TestBrowser drives headless Chromium through the consent page as several
// visitors. It needs built web assets and Playwright's Chromium, so it only
// runs when ANUBIS_BROWSER_TEST is set.
func TestBrowser(t *testing.T) {
	if os.Getenv("ANUBIS_BROWSER_TEST") == "" {
		t.Skip("set ANUBIS_BROWSER_TEST=1 to run this test in a real browser")
	}

	// The fallback check takes long enough (about a million hashes) that the
	// Stop visit can tell the page ended its miners before it moved on.
	site, shares := startSite(t, browserBots, 5, "/protected", lib.Options{})
	protected := site + "/protected"

	// Another origin on the same site embeds the protected page.
	embed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<!doctype html><title>embed</title><iframe src=%q width="800" height="600"></iframe>`, protected)
	}))
	t.Cleanup(embed.Close)

	visit := func(t *testing.T, visitor string) browserRun {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "node", "testdata/browser.mjs", protected, visitor, embed.URL)
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("browser run failed: %v\n%s", err, out)
		}
		var run browserRun
		if err := json.Unmarshal(out, &run); err != nil {
			t.Fatalf("can't read browser output: %v\n%s", err, out)
		}
		t.Logf("statuses: %q, share checks: %d (%d lost), proofs: %q", run.StatusMessages, run.Checks, run.LostChecks, run.proofs())
		return run
	}

	consentPage := func(t *testing.T, run browserRun) {
		t.Helper()
		if len(run.RandomXBeforeChoice) != 0 {
			t.Errorf("RandomX assets were requested before the visitor chose: %v", run.RandomXBeforeChoice)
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
	}
	reachedSite := func(t *testing.T, body string) {
		t.Helper()
		if !strings.Contains(body, "protected content") {
			t.Errorf("did not reach the protected site, ended with %q", body)
		}
	}
	noRandomX := func(t *testing.T, run browserRun) {
		t.Helper()
		if len(run.RandomXURLs) != 0 {
			t.Errorf("RandomX URLs were requested: %v", run.RandomXURLs)
		}
		if len(run.ScriptsWithRandomX) != 0 {
			t.Errorf("responses carried the RandomX library: %v", run.ScriptsWithRandomX)
		}
		if len(run.UnreadBodies) != 0 {
			t.Errorf("could not read these responses to check them for RandomX: %v", run.UnreadBodies)
		}
	}
	waitedForExtensions := func(t *testing.T, run browserRun) {
		t.Helper()
		switch {
		case !run.ExtensionWaited || run.PassedWithoutExtension:
			t.Error("the page sent its proof without waiting for challenge extensions")
		case run.PassedBeforeExtension:
			t.Error("the page sent its proof before a challenge extension finished")
		}
	}
	proofs := func(t *testing.T, run browserRun, want ...string) {
		t.Helper()
		if got := run.proofs(); !slices.Equal(got, want) {
			t.Errorf("pass-challenge requests %q, want %q", got, want)
		}
	}
	checks := func(t *testing.T, run browserRun, want, lost int) {
		t.Helper()
		if run.Checks != want || run.LostChecks != lost {
			t.Errorf("the page sent %d share checks with %d lost, want %d with %d lost", run.Checks, run.LostChecks, want, lost)
		}
	}
	oneShareAtThePool := func(t *testing.T) {
		t.Helper()
		select {
		case sub := <-shares:
			t.Logf("pool received share for job %s, nonce %s", sub.JobID, sub.Nonce)
		case <-time.After(5 * time.Second):
			t.Error("the agreeing visitor's share never reached the pool")
		}
		select {
		case sub := <-shares:
			t.Errorf("the pool received a second share: %+v", sub)
		case <-time.After(time.Second):
		}
	}

	t.Run("decline", func(t *testing.T) {
		run := visit(t, "decline")
		consentPage(t, run)
		reachedSite(t, run.Body)
		noRandomX(t, run)
		waitedForExtensions(t, run)
		proofs(t, run, "sha256/document")
		checks(t, run, 0, 0)
	})

	t.Run("agree", func(t *testing.T) {
		run := visit(t, "agree")
		consentPage(t, run)
		reachedSite(t, run.Body)
		waitedForExtensions(t, run)
		proofs(t, run, "share/document")
		checks(t, run, 1, 0)
		if len(run.ScriptsWithRandomX) == 0 {
			t.Error("agreeing never fetched the RandomX library")
		}
		if run.HashRate <= 0 {
			t.Error("no hash rate was reported while mining")
		}
		if run.MinerWorkers != run.Workers {
			t.Errorf("the page said %d workers but started %d", run.Workers, run.MinerWorkers)
		}
		t.Logf("browser hash rate: %.1f H/s with %d workers, %d ms from agreeing to the first hash, %d ms to the last report", run.HashRate, run.Workers, run.SetupMs, run.MiningMs)
		oneShareAtThePool(t)
	})

	t.Run("stop", func(t *testing.T) {
		run := visit(t, "stop")
		consentPage(t, run)
		reachedSite(t, run.Body)
		waitedForExtensions(t, run)
		proofs(t, run, "sha256/document")
		checks(t, run, 0, 0)
		if !run.StopFocused {
			t.Error("the Stop button did not have focus while mining")
		}
		if run.MinerWorkers == 0 || !run.MinersClosedBeforePass {
			t.Errorf("pressing Stop did not end all %d mining workers before the page moved on", run.MinerWorkers)
		}
		if !slices.ContainsFunc(run.StatusMessages, func(s string) bool { return strings.HasPrefix(s, "Mining stopped.") }) {
			t.Errorf("the visitor was not told mining stopped: %q", run.StatusMessages)
		}
	})

	t.Run("close", func(t *testing.T) {
		run := visit(t, "close")
		consentPage(t, run)
		proofs(t, run)
		checks(t, run, 0, 0)
		if run.MinerWorkers == 0 || run.WorkersRunningAfterClose != 0 {
			t.Errorf("%d of %d mining workers still ran after the page closed", run.WorkersRunningAfterClose, run.MinerWorkers)
		}
		t.Logf("every worker ended %d ms after the page closed", run.WorkersEndedMs)
	})

	t.Run("unavailable", func(t *testing.T) {
		monero.HoldVerifier(t)
		run := visit(t, "unavailable")
		consentPage(t, run)
		reachedSite(t, run.Body)
		waitedForExtensions(t, run)
		proofs(t, run, "sha256/document")
		checks(t, run, 1, 0)
		if run.NavigationsWhileChecking != 0 {
			t.Errorf("the page navigated %d times between the share and the standard check", run.NavigationsWhileChecking)
		}
		if !slices.ContainsFunc(run.StatusMessages, func(s string) bool {
			return strings.HasPrefix(s, "The site could not check the mined result")
		}) {
			t.Errorf("the visitor was not told why the standard check runs: %q", run.StatusMessages)
		}
	})

	// The server checks the share, and its reply is lost. The page asks
	// again, gets the stored result and passes with the share: one hash,
	// one share at the pool, and no standard check.
	t.Run("lost reply", func(t *testing.T) {
		run := visit(t, "lost")
		consentPage(t, run)
		reachedSite(t, run.Body)
		waitedForExtensions(t, run)
		proofs(t, run, "share/document")
		checks(t, run, 2, 1)
		if slices.ContainsFunc(run.StatusMessages, func(s string) bool { return strings.Contains(s, "standard check") }) {
			t.Errorf("the page ran the standard check: %q", run.StatusMessages)
		}
		oneShareAtThePool(t)
	})

	// The server has forgotten the challenge of a page that was open for
	// longer than a challenge lives. The page must get a fresh one and ask
	// again before it does any work.
	t.Run("stale", func(t *testing.T) {
		run := visit(t, "stale")
		consentPage(t, run)
		reachedSite(t, run.Body)
		noRandomX(t, run)
		proofs(t, run, "sha256/document")
		checks(t, run, 0, 0)
		if !run.FreshChallenge {
			t.Error("the page did not get a fresh challenge")
		}
	})

	t.Run("framed", func(t *testing.T) {
		run := visit(t, "framed")
		reachedSite(t, run.FrameBody)
		noRandomX(t, run)
		waitedForExtensions(t, run)
		proofs(t, run, "sha256/document")
	})
}
