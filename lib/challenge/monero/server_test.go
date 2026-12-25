package monero_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/lib"
	"github.com/TecharoHQ/anubis/lib/challenge/monero"
	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum/stratumtest"
)

// A syntactically valid mainnet address whose keys are filler bytes, the same
// one lib/config's tests build with fakeMoneroAddress. Nobody holds its keys,
// and the fake pool accepts any login.
const fakeWallet = "42GcvFXaX6p3rZwuSi5uqJ3rZwuSi5uqJ3rZwuSi5uqJ3rZwuSi5uqJ3rZwuSi5uqJ3rZwuSi5uqJ3rZwuSi5uqJ2vLKjmY"

// twoRules has a cheap and a dear monero rule on different paths.
const twoRules = `bots:
  - name: cheap
    path_regex: ^/cheap/
    action: CHALLENGE
    challenge:
      algorithm: monero
      difficulty: 1
  - name: dear
    path_regex: ^/dear/
    action: CHALLENGE
    challenge:
      algorithm: monero
      difficulty: 3
`

// startSite runs Anubis with bots and a monero block for a fake pool in front
// of a page that says "protected content", and waits until it offers mining
// at offerPath. Every hash is a share for the fake pool, which reports the
// shares it receives.
//
// Requests reach Anubis without Sec-Fetch-Dest, so that a framed page in a
// browser test has to notice the frame itself. TestImpl covers the header.
func startSite(t *testing.T, bots string, fallbackDifficulty int, offerPath string, opts lib.Options) (string, <-chan stratumtest.SubmitParams) {
	t.Helper()

	pool := stratumtest.New(t)
	shares := pool.Serve(stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))

	fname := filepath.Join(t.TempDir(), "policy.yaml")
	policy := bots + fmt.Sprintf("monero:\n  pool: %s\n  wallet: %s\n  fallbackDifficulty: %d\n", pool.Addr(), fakeWallet, fallbackDifficulty)
	if err := os.WriteFile(fname, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := lib.LoadPoliciesOrDefault(t.Context(), fname, anubis.DefaultDifficulty, "info", false)
	if err != nil {
		t.Fatal(err)
	}

	opts.Policy = pol
	opts.Next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "protected content")
	})
	opts.CookieExpiration = anubis.CookieDefaultExpirationTime
	opts.CookieSameSite = http.SameSiteLaxMode
	srv, err := lib.New(opts)
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Real-IP", "127.0.0.1")
		r.Header.Del("Sec-Fetch-Dest")
		srv.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)

	waitForMiningOffer(t, ts.URL+offerPath)
	return ts.URL, shares
}

// visitor is one browser with its own cookies. It doesn't follow redirects.
type visitor struct {
	t      *testing.T
	site   string
	client *http.Client
}

func newVisitor(t *testing.T, site string) *visitor {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &visitor{t: t, site: site, client: &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}}
}

// navigation is what a browser sends when it loads a page, plus header.
func navigation(header http.Header) http.Header {
	out := http.Header{"Accept": {"text/html,application/xhtml+xml"}, "Sec-Fetch-Mode": {"navigate"}}
	for k, vs := range header {
		out[k] = vs
	}
	return out
}

// fetchHeaders are what the page's fetch sends instead.
var fetchHeaders = http.Header{"Accept": {"*/*"}, "Sec-Fetch-Mode": {"cors"}}

func (v *visitor) get(path string, header http.Header) (*http.Response, string) {
	v.t.Helper()
	return v.do(http.MethodGet, path, "", header)
}

func (v *visitor) do(method, path, body string, header http.Header) (*http.Response, string) {
	v.t.Helper()
	req, err := http.NewRequest(method, v.site+path, strings.NewReader(body))
	if err != nil {
		v.t.Fatal(err)
	}
	req.Header = header.Clone()
	if req.Header == nil {
		req.Header = http.Header{}
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := v.client.Do(req)
	if err != nil {
		v.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		v.t.Fatal(err)
	}
	return resp, string(out)
}

// challengePage is what a visitor's browser reads from the monero page.
type challengePage struct {
	ID         string
	RandomData string
	Mining     *struct {
		Blob       string `json:"blob"`
		Seed       string `json:"seed"`
		Difficulty int    `json:"difficulty"`
	}
	SHA256Difficulty int
}

var jsonScriptRE = regexp.MustCompile(`(?s)<script[^>]*id="(anubis_challenge|anubis_monero)"[^>]*>(.*?)</script>`)

func (v *visitor) challenge(path string, header http.Header) challengePage {
	v.t.Helper()
	_, body := v.get(path, navigation(header))

	var page challengePage
	for _, m := range jsonScriptRE.FindAllStringSubmatch(body, -1) {
		var err error
		switch m[1] {
		case "anubis_challenge":
			var c struct {
				Challenge struct {
					ID         string `json:"id"`
					RandomData string `json:"randomData"`
				} `json:"challenge"`
			}
			err = json.Unmarshal([]byte(m[2]), &c)
			page.ID, page.RandomData = c.Challenge.ID, c.Challenge.RandomData
		case "anubis_monero":
			var d struct {
				Mining           json.RawMessage `json:"mining"`
				SHA256Difficulty int             `json:"sha256Difficulty"`
			}
			if err = json.Unmarshal([]byte(m[2]), &d); err == nil {
				page.SHA256Difficulty = d.SHA256Difficulty
				err = json.Unmarshal(d.Mining, &page.Mining)
			}
		}
		if err != nil {
			v.t.Fatal(err)
		}
	}
	if page.ID == "" || page.SHA256Difficulty == 0 {
		v.t.Fatalf("%s did not serve a monero challenge page:\n%s", path, body)
	}
	return page
}

// mine mines the page's work and returns the share check's form for it.
func (v *visitor) mine(page challengePage) url.Values {
	v.t.Helper()
	if page.Mining == nil {
		v.t.Fatal("the page offered no mining work")
	}
	nonce, hash := monero.Mine(v.t, page.Mining.Blob, page.Mining.Seed, page.Mining.Difficulty)
	return url.Values{"id": {page.ID}, "nonce": {nonce}, "hash": {hash}, "elapsedTime": {"1234"}}
}

// checkShare sends form to the share check, as the page's fetch does, and
// returns the result it reports.
func (v *visitor) checkShare(form url.Values) (*http.Response, string) {
	v.t.Helper()
	resp, body := v.do(http.MethodPost, monero.CheckSharePath, form.Encode(), fetchHeaders)
	var got struct {
		Result string `json:"result"`
	}
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			v.t.Fatalf("the share check answered %q: %v", body, err)
		}
	}
	return resp, got.Result
}

// share does what an agreeing visitor's page does: it mines the page's work,
// has the share checked, and returns pass-challenge parameters.
func (v *visitor) share(page challengePage) url.Values {
	v.t.Helper()
	if resp, result := v.checkShare(v.mine(page)); result != "success" {
		v.t.Fatalf("the share check answered %d %q", resp.StatusCode, result)
	}
	return url.Values{"proof": {"share"}}
}

// sha256 solves the page's standard check and returns pass-challenge
// parameters for it.
func (v *visitor) sha256(page challengePage) url.Values {
	prefix := strings.Repeat("0", page.SHA256Difficulty)
	for nonce := 0; ; nonce++ {
		sum := sha256.Sum256([]byte(page.RandomData + strconv.Itoa(nonce)))
		if response := hex.EncodeToString(sum[:]); strings.HasPrefix(response, prefix) {
			return url.Values{"proof": {"sha256"}, "nonce": {strconv.Itoa(nonce)}, "response": {response}, "elapsedTime": {"1234"}}
		}
	}
}

func (v *visitor) pass(page challengePage, redir string, proof url.Values) (*http.Response, string) {
	v.t.Helper()
	q := url.Values{"id": {page.ID}, "redir": {redir}}
	for k, vs := range proof {
		q[k] = vs
	}
	return v.get(anubis.APIPrefix+"pass-challenge?"+q.Encode(), navigation(nil))
}

func hasAuthCookie(resp *http.Response) bool {
	for _, c := range resp.Cookies() {
		if c.Name == anubis.CookieName && c.Value != "" && c.MaxAge >= 0 {
			return true
		}
	}
	return false
}

// A proof only counts for the rule that issued its challenge.
func TestProofIsBoundToItsRule(t *testing.T) {
	site, _ := startSite(t, twoRules, 1, "/cheap/page", lib.Options{})

	for _, tt := range []struct {
		name   string
		proof  func(*visitor, challengePage) url.Values
		redir  string
		status int
	}{
		{"share for the issuing rule", (*visitor).share, "/cheap/page", http.StatusFound},
		{"share for another rule", (*visitor).share, "/dear/page", http.StatusForbidden},
		{"standard check for the issuing rule", (*visitor).sha256, "/cheap/page", http.StatusFound},
		{"standard check for another rule", (*visitor).sha256, "/dear/page", http.StatusForbidden},
	} {
		t.Run(tt.name, func(t *testing.T) {
			v := newVisitor(t, site)
			page := v.challenge("/cheap/page", nil)

			resp, body := v.pass(page, tt.redir, tt.proof(v, page))
			if resp.StatusCode != tt.status {
				t.Fatalf("got status %d, want %d:\n%s", resp.StatusCode, tt.status, body)
			}
			if got, want := hasAuthCookie(resp), tt.status == http.StatusFound; got != want {
				t.Errorf("auth cookie set: %v, want %v", got, want)
			}
		})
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
