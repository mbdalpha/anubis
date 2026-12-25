package config

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/sha3"
)

// MoneroAlgorithm is the challenge algorithm that asks visitors whether they
// will mine Monero for the site owner.
const MoneroAlgorithm = "monero"

// MaxMoneroDifficulty caps the difficulty of the monero algorithm. Difficulty N
// means 2^N expected hashes, and a visitor searches 2^16 nonces, so a higher cap
// would leave a visible share of visitors without a solution.
const MaxMoneroDifficulty = 12

// The SHA-256 difficulty for visitors who don't mine stays in this range. Zero
// needs no work, and above six the standard check takes so long that declining
// to mine stops being a fair choice.
const (
	MinMoneroFallbackDifficulty = 1
	MaxMoneroFallbackDifficulty = 6
)

var (
	ErrInvalidMoneroConfig             = errors.New("config: invalid monero configuration")
	ErrMoneroNotConfigured             = errors.New("config: the monero challenge algorithm needs a top-level monero block")
	ErrMoneroDifficultyTooHigh         = errors.New("config.ChallengeRules: monero difficulty is too high (must be <= " + strconv.Itoa(MaxMoneroDifficulty) + ")")
	ErrNoMoneroPool                    = errors.New("config.Monero: must define pool")
	ErrInvalidMoneroPool               = errors.New("config.Monero: pool must be host:port")
	ErrNoMoneroWallet                  = errors.New("config.Monero: must define wallet")
	ErrInvalidMoneroWallet             = errors.New("config.Monero: wallet is not a valid Monero mainnet address")
	ErrInvalidMoneroFallbackDifficulty = errors.New("config.Monero: fallbackDifficulty must be between " + strconv.Itoa(MinMoneroFallbackDifficulty) + " and " + strconv.Itoa(MaxMoneroFallbackDifficulty))
)

// Monero configures the pool that the monero challenge algorithm mines for.
type Monero struct {
	// FallbackDifficulty is the SHA-256 difficulty for visitors who decline to
	// mine, or who get the challenge while the pool is unavailable. Without it,
	// WithDefaultDifficulty fills in the operator's default difficulty.
	FallbackDifficulty *int   `json:"fallbackDifficulty,omitempty" yaml:"fallbackDifficulty,omitempty"`
	Pool               string `json:"pool" yaml:"pool"`
	Wallet             string `json:"wallet" yaml:"wallet"`
	Password           string `json:"password,omitempty" yaml:"password,omitempty"`
	TLS                bool   `json:"tls,omitempty" yaml:"tls,omitempty"`
}

func (m *Monero) Valid() error {
	var errs []error

	if m.Pool == "" {
		errs = append(errs, ErrNoMoneroPool)
	} else if err := validHostPort(m.Pool); err != nil {
		errs = append(errs, fmt.Errorf("%w: %q: %w", ErrInvalidMoneroPool, m.Pool, err))
	}

	if m.Wallet == "" {
		errs = append(errs, ErrNoMoneroWallet)
	} else if err := validMoneroAddress(m.Wallet); err != nil {
		errs = append(errs, fmt.Errorf("%w: %w", ErrInvalidMoneroWallet, err))
	}

	if m.FallbackDifficulty != nil && !validFallbackDifficulty(*m.FallbackDifficulty) {
		errs = append(errs, fmt.Errorf("%w, got: %d", ErrInvalidMoneroFallbackDifficulty, *m.FallbackDifficulty))
	}

	if len(errs) != 0 {
		return errors.Join(ErrInvalidMoneroConfig, errors.Join(errs...))
	}

	return nil
}

// WithDefaultDifficulty returns a copy of m whose FallbackDifficulty is set,
// to defaultDifficulty when the policy file leaves it out. That value must be
// in the same range.
func (m Monero) WithDefaultDifficulty(defaultDifficulty int) (*Monero, error) {
	if m.FallbackDifficulty == nil {
		if !validFallbackDifficulty(defaultDifficulty) {
			return nil, fmt.Errorf("%w: fallbackDifficulty is not set and the default difficulty is %d, so set it", ErrInvalidMoneroFallbackDifficulty, defaultDifficulty)
		}
		m.FallbackDifficulty = &defaultDifficulty
	}
	return &m, nil
}

// SHA256Difficulty is the difficulty of the SHA-256 challenge that visitors get
// instead of mining. It needs a FallbackDifficulty, which policy.ParseConfig
// always sets with WithDefaultDifficulty.
func (m *Monero) SHA256Difficulty() int {
	return *m.FallbackDifficulty
}

func validFallbackDifficulty(d int) bool {
	return d >= MinMoneroFallbackDifficulty && d <= MaxMoneroFallbackDifficulty
}

func validHostPort(hostport string) error {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return err
	}
	if host == "" {
		return errors.New("missing host")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

// moneroRuleErrors checks every rule that uses the monero algorithm.
func moneroRuleErrors(m *Monero, bots []BotConfig, thresholds []Threshold) []error {
	var errs []error

	check := func(name string, cr *ChallengeRules) {
		if cr == nil || cr.Algorithm != MoneroAlgorithm {
			return
		}
		if m == nil {
			errs = append(errs, fmt.Errorf("%w: rule %q", ErrMoneroNotConfigured, name))
		}
		if cr.Difficulty > MaxMoneroDifficulty {
			errs = append(errs, fmt.Errorf("%w: rule %q has %d", ErrMoneroDifficultyTooHigh, name, cr.Difficulty))
		}
	}

	for _, b := range bots {
		check(b.Name, b.Challenge)
	}
	for _, t := range thresholds {
		check(t.Name, t.Challenge)
	}

	return errs
}

const moneroBase58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// moneroBlockChars maps a block of n bytes to the number of characters that
// Monero's base58 uses for it. Full blocks are 8 bytes in 11 characters.
var moneroBlockChars = [...]int{0, 2, 3, 5, 6, 7, 9, 10, 11}

// Monero mainnet network prefixes.
const (
	moneroStandardPrefix   = 18
	moneroIntegratedPrefix = 19
	moneroSubaddressPrefix = 42
)

// validMoneroAddress checks the encoding, checksum, network and length of a
// Monero address. It cannot tell whether anyone holds the keys.
func validMoneroAddress(addr string) error {
	raw, err := decodeMoneroBase58(addr)
	if err != nil {
		return err
	}
	if len(raw) < 5 {
		return errors.New("address is too short")
	}

	body, sum := raw[:len(raw)-4], raw[len(raw)-4:]
	h := sha3.NewLegacyKeccak256()
	h.Write(body)
	if !bytes.Equal(h.Sum(nil)[:4], sum) {
		return errors.New("checksum mismatch, check for a typo")
	}

	// All three mainnet prefixes are below 0x80, so they are one varint byte.
	switch {
	case body[0] == moneroStandardPrefix && len(body) == 65,
		body[0] == moneroSubaddressPrefix && len(body) == 65,
		body[0] == moneroIntegratedPrefix && len(body) == 73:
		return nil
	}
	return fmt.Errorf("network prefix %d with %d bytes is not a mainnet address", body[0], len(body))
}

func decodeMoneroBase58(s string) ([]byte, error) {
	var out []byte
	for len(s) > 0 {
		block := s[:min(11, len(s))]
		s = s[len(block):]

		size := slices.Index(moneroBlockChars[:], len(block))
		if size <= 0 {
			return nil, errors.New("invalid length")
		}

		var v uint64
		for _, c := range []byte(block) {
			digit := strings.IndexByte(moneroBase58Alphabet, c)
			if digit < 0 {
				return nil, fmt.Errorf("invalid character %q", c)
			}
			hi, lo := bits.Mul64(v, 58)
			lo, carry := bits.Add64(lo, uint64(digit), 0)
			if hi != 0 || carry != 0 {
				return nil, errors.New("block overflow")
			}
			v = lo
		}
		if size < 8 && v>>(8*size) != 0 {
			return nil, errors.New("block overflow")
		}

		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], v)
		out = append(out, buf[8-size:]...)
	}
	return out, nil
}
