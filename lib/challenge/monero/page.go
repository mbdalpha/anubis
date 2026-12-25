package monero

import (
	"math"

	"github.com/TecharoHQ/anubis/lib/localization"
)

// The consent page tells visitors roughly how long mining takes. These are
// estimates for a single browser worker, which is the slowest case.
const (
	estimatedHashRate     = 80.0 // hashes per second
	estimatedSetupSeconds = 3.0  // building the 256 MiB RandomX cache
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
		"js_calculation_error_msg",
	}
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		out[k] = loc.T(k)
	}
	return out
}
