package config

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/sha3"
)

// fakeMoneroAddress encodes an address around repeated filler bytes, so that the
// tests never contain a real wallet address.
func fakeMoneroAddress(prefix byte, filler byte, keyBytes int) string {
	body := append([]byte{prefix}, bytes.Repeat([]byte{filler}, keyBytes)...)
	h := sha3.NewLegacyKeccak256()
	h.Write(body)
	raw := append(body, h.Sum(nil)[:4]...)

	var sb strings.Builder
	for len(raw) > 0 {
		block := raw[:min(8, len(raw))]
		raw = raw[len(block):]

		var buf [8]byte
		copy(buf[8-len(block):], block)
		v := binary.BigEndian.Uint64(buf[:])

		chars := make([]byte, moneroBlockChars[len(block)])
		for i := len(chars) - 1; i >= 0; i-- {
			chars[i] = moneroBase58Alphabet[v%58]
			v /= 58
		}
		sb.Write(chars)
	}
	return sb.String()
}

func TestFakeMoneroAddressShape(t *testing.T) {
	if got := len(fakeMoneroAddress(moneroStandardPrefix, 0x11, 64)); got != 95 {
		t.Errorf("standard address has %d characters, want 95", got)
	}
	if got := len(fakeMoneroAddress(moneroIntegratedPrefix, 0x11, 72)); got != 106 {
		t.Errorf("integrated address has %d characters, want 106", got)
	}
	if got := fakeMoneroAddress(moneroStandardPrefix, 0x11, 64)[0]; got != '4' {
		t.Errorf("standard address starts with %q, want '4'", got)
	}
	if got := fakeMoneroAddress(moneroSubaddressPrefix, 0x11, 64)[0]; got != '8' {
		t.Errorf("subaddress starts with %q, want '8'", got)
	}
}

// The block vectors come from Monero's tests/unit_tests/base58.cpp, so the
// decoder is checked against Monero itself and not only against
// fakeMoneroAddress.
func TestDecodeMoneroBase58(t *testing.T) {
	for _, tt := range []struct {
		input   string
		want    string
		wantErr bool
	}{
		{input: "11", want: "00"},
		{input: "5Q", want: "ff"},
		{input: "LUv", want: "ffff"},
		{input: "15R", want: "0100"},
		{input: "2UzHL", want: "ffffff"},
		{input: "VtB5VXc", want: "ffffffffff"},
		{input: "Ahg1opVcGW", want: "ffffffffffffff"},
		{input: "1111111111z", want: "0000000000000039"},
		{input: "jpXCZedGfVQ", want: "ffffffffffffffff"},
		{input: "jpXCZedGfVQ5Q", want: "ffffffffffffffffff"},
		{input: "1", wantErr: true},
		{input: "1111", wantErr: true},
		{input: "0O", wantErr: true},
		{input: "zzz", wantErr: true},
		{input: "zzzzzzzzzzz", wantErr: true},
	} {
		t.Run(tt.input, func(t *testing.T) {
			got, err := decodeMoneroBase58(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("decoded to %x, want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprintf("%x", got) != tt.want {
				t.Fatalf("got %x, want %s", got, tt.want)
			}
		})
	}
}

func TestMoneroValid(t *testing.T) {
	standard := fakeMoneroAddress(moneroStandardPrefix, 0x11, 64)

	// Swap one character for another in the alphabet to simulate a typo.
	typo := []byte(standard)
	typo[20] = moneroBase58Alphabet[(strings.IndexByte(moneroBase58Alphabet, typo[20])+1)%58]

	for _, tt := range []struct {
		name  string
		input Monero
		err   error
	}{
		{
			name:  "standard address",
			input: Monero{Pool: "pool.example.com:3333", Wallet: standard},
		},
		{
			name:  "subaddress",
			input: Monero{Pool: "pool.example.com:3333", Wallet: fakeMoneroAddress(moneroSubaddressPrefix, 0x22, 64)},
		},
		{
			name:  "integrated address",
			input: Monero{Pool: "pool.example.com:3333", Wallet: fakeMoneroAddress(moneroIntegratedPrefix, 0x33, 72)},
		},
		{
			name:  "IPv6 pool with TLS and the lowest fallback difficulty",
			input: Monero{Pool: "[2001:db8::1]:443", Wallet: standard, TLS: true, FallbackDifficulty: new(1)},
		},
		{
			name:  "highest fallback difficulty",
			input: Monero{Pool: "pool.example.com:3333", Wallet: standard, FallbackDifficulty: new(6)},
		},
		{
			name:  "no pool",
			input: Monero{Wallet: standard},
			err:   ErrNoMoneroPool,
		},
		{
			name:  "pool without port",
			input: Monero{Pool: "pool.example.com", Wallet: standard},
			err:   ErrInvalidMoneroPool,
		},
		{
			name:  "pool with URL scheme",
			input: Monero{Pool: "stratum+tcp://pool.example.com:3333", Wallet: standard},
			err:   ErrInvalidMoneroPool,
		},
		{
			name:  "pool port out of range",
			input: Monero{Pool: "pool.example.com:70000", Wallet: standard},
			err:   ErrInvalidMoneroPool,
		},
		{
			name:  "pool port zero",
			input: Monero{Pool: "pool.example.com:0", Wallet: standard},
			err:   ErrInvalidMoneroPool,
		},
		{
			name:  "no wallet",
			input: Monero{Pool: "pool.example.com:3333"},
			err:   ErrNoMoneroWallet,
		},
		{
			name:  "documentation placeholder",
			input: Monero{Pool: "pool.example.com:3333", Wallet: "YOUR_MONERO_WALLET_ADDRESS"},
			err:   ErrInvalidMoneroWallet,
		},
		{
			name:  "typo",
			input: Monero{Pool: "pool.example.com:3333", Wallet: string(typo)},
			err:   ErrInvalidMoneroWallet,
		},
		{
			name:  "truncated",
			input: Monero{Pool: "pool.example.com:3333", Wallet: standard[:94]},
			err:   ErrInvalidMoneroWallet,
		},
		{
			name:  "testnet address",
			input: Monero{Pool: "pool.example.com:3333", Wallet: fakeMoneroAddress(53, 0x11, 64)},
			err:   ErrInvalidMoneroWallet,
		},
		{
			name:  "standard prefix with integrated length",
			input: Monero{Pool: "pool.example.com:3333", Wallet: fakeMoneroAddress(moneroStandardPrefix, 0x11, 72)},
			err:   ErrInvalidMoneroWallet,
		},
		{
			name:  "negative fallback difficulty",
			input: Monero{Pool: "pool.example.com:3333", Wallet: standard, FallbackDifficulty: new(-1)},
			err:   ErrInvalidMoneroFallbackDifficulty,
		},
		{
			name:  "fallback difficulty zero needs no work",
			input: Monero{Pool: "pool.example.com:3333", Wallet: standard, FallbackDifficulty: new(0)},
			err:   ErrInvalidMoneroFallbackDifficulty,
		},
		{
			name:  "fallback difficulty that makes declining impractical",
			input: Monero{Pool: "pool.example.com:3333", Wallet: standard, FallbackDifficulty: new(7)},
			err:   ErrInvalidMoneroFallbackDifficulty,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.input.Valid()
			if tt.err == nil {
				if err != nil {
					t.Fatalf("want no error, got: %v", err)
				}
				return
			}
			if !errors.Is(err, tt.err) {
				t.Fatalf("want %v, got: %v", tt.err, err)
			}
			if !errors.Is(err, ErrInvalidMoneroConfig) {
				t.Errorf("want error to wrap %v, got: %v", ErrInvalidMoneroConfig, err)
			}
		})
	}
}

func TestMoneroValidReportsEveryProblem(t *testing.T) {
	err := (&Monero{FallbackDifficulty: new(99)}).Valid()
	for _, want := range []error{ErrNoMoneroPool, ErrNoMoneroWallet, ErrInvalidMoneroFallbackDifficulty} {
		if !errors.Is(err, want) {
			t.Errorf("want %v in: %v", want, err)
		}
	}
}

func TestLoadMoneroRules(t *testing.T) {
	moneroBlock := fmt.Sprintf("monero:\n  pool: pool.example.com:3333\n  wallet: %s\n", fakeMoneroAddress(moneroStandardPrefix, 0x11, 64))

	bot := func(algorithm string, difficulty int) string {
		return fmt.Sprintf(`bots:
  - name: everyone
    path_regex: .*
    action: CHALLENGE
    challenge:
      algorithm: %s
      difficulty: %d
`, algorithm, difficulty)
	}

	threshold := `thresholds:
  - name: mine
    expression: weight > 0
    action: CHALLENGE
    challenge:
      algorithm: monero
      difficulty: 8
`

	for _, tt := range []struct {
		name string
		yaml string
		err  error
	}{
		{
			name: "monero rule with monero block",
			yaml: bot("monero", 9) + moneroBlock,
		},
		{
			name: "monero block without monero rules",
			yaml: bot("fast", 4) + moneroBlock,
		},
		{
			name: "monero rule without monero block",
			yaml: bot("monero", 9),
			err:  ErrMoneroNotConfigured,
		},
		{
			name: "monero threshold without monero block",
			yaml: bot("fast", 4) + threshold,
			err:  ErrMoneroNotConfigured,
		},
		{
			name: "monero difficulty above the nonce range",
			yaml: bot("monero", MaxMoneroDifficulty+1) + moneroBlock,
			err:  ErrMoneroDifficultyTooHigh,
		},
		{
			name: "invalid monero block",
			yaml: bot("monero", 9) + "monero:\n  pool: pool.example.com\n  wallet: YOUR_MONERO_WALLET_ADDRESS\n",
			err:  ErrInvalidMoneroConfig,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Load(strings.NewReader(tt.yaml), tt.name)
			if tt.err == nil {
				if err != nil {
					t.Fatalf("want no error, got: %v", err)
				}
				if c.Monero == nil {
					t.Fatal("monero block was dropped")
				}
				return
			}
			if !errors.Is(err, tt.err) {
				t.Fatalf("want %v, got: %v", tt.err, err)
			}
		})
	}
}
