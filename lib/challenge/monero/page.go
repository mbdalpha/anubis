package monero

import (
	"math"

	"github.com/TecharoHQ/anubis/lib/localization"
)

// The consent page tells visitors roughly how long mining takes, for a single
// browser worker, which is the slowest case. The numbers were measured in
// headless Chromium 159 on a Ryzen 9 3900X (lib/challenge/monero/browser_test.go
// with BROWSER_CORES=2): 13.8 hashes per second, and 0.8 seconds from agreeing
// to the first hash. Four workers on the same machine reached 34.9.
const (
	estimatedHashRate     = 14.0 // hashes per second
	estimatedSetupSeconds = 1.0  // fetching the worker and building the cache
)

// estimateSeconds rounds the expected time for 2^difficulty hashes up to the
// next five seconds.
func estimateSeconds(difficulty int) int {
	s := estimatedSetupSeconds + math.Ldexp(1, difficulty)/estimatedHashRate
	return int(math.Ceil(s/5) * 5)
}

// scriptStrings are the messages the page's script shows, localized here so
// that the script doesn't fetch a translation table.
func scriptStrings(loc *localization.SimpleLocalizer) map[string]string {
	keys := []string{
		"monero_preparing",
		"monero_mining",
		"monero_standard_check",
		"monero_stopped",
		"monero_out_of_memory",
		"monero_failed",
		"monero_unavailable",
		"monero_rejected",
		"js_calculation_error_msg",
	}
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		out[k] = loc.T(k)
	}
	return out
}
