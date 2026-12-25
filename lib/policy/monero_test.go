package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/TecharoHQ/anubis/lib/config"
)

// A syntactically valid mainnet address whose keys are filler bytes, the same
// one lib/config's tests build with fakeMoneroAddress. Nobody holds its keys.
const fakeWallet = "42GcvFXaX6p3rZwuSi5uqJ3rZwuSi5uqJ3rZwuSi5uqJ3rZwuSi5uqJ3rZwuSi5uqJ3rZwuSi5uqJ3rZwuSi5uqJ2vLKjmY"

func TestMoneroFallbackDifficulty(t *testing.T) {
	policy := func(fallback string) string {
		return `bots:
  - name: everyone
    path_regex: .*
    action: CHALLENGE
    challenge:
      algorithm: monero
      difficulty: 8
monero:
  pool: pool.example.com:3333
  wallet: ` + fakeWallet + "\n" + fallback
	}

	for _, tt := range []struct {
		name              string
		fallback          string
		defaultDifficulty int
		want              int
		err               error
	}{
		{"omitted takes the operator's default", "", 3, 3, nil},
		{"set wins over the default", "  fallbackDifficulty: 2\n", 5, 2, nil},
		{"omitted with a default of zero", "", 0, 0, config.ErrInvalidMoneroFallbackDifficulty},
		{"omitted with a default above six", "", 8, 0, config.ErrInvalidMoneroFallbackDifficulty},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pc, err := ParseConfig(t.Context(), strings.NewReader(policy(tt.fallback)), "monero.yaml", tt.defaultDifficulty, "info", false)
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("want %v, got: %v", tt.err, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := pc.Monero.SHA256Difficulty(); got != tt.want {
				t.Errorf("fallback difficulty is %d, want %d", got, tt.want)
			}
		})
	}
}
