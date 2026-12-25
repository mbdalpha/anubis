package stratum

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum/stratumtest"
)

const testLogin = "WALLET-PLACEHOLDER"

func startClient(t *testing.T, pool *stratumtest.Pool, onJob func(Job)) *Client {
	t.Helper()

	c := New(Config{
		Addr:       pool.Addr(),
		Login:      testLogin,
		Agent:      "anubis-test",
		OnJob:      onJob,
		MinBackoff: 10 * time.Millisecond,
		MaxBackoff: 50 * time.Millisecond,
	}, slog.New(slog.DiscardHandler))

	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { c.Run(ctx) })
	t.Cleanup(func() {
		cancel()
		wg.Wait()
	})
	return c
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func currentID(c *Client) string {
	job, ok := c.Current()
	if !ok {
		return ""
	}
	return job.ID
}

func TestLoginAndJob(t *testing.T) {
	pool := stratumtest.New(t)
	jobs := make(chan Job, 4)
	c := startClient(t, pool, func(j Job) { jobs <- j })

	if _, ok := c.Current(); ok {
		t.Fatal("client has a job before logging in")
	}

	conn := pool.Accept(t)
	login := conn.Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))

	if login.Login != testLogin || login.Pass != "x" || login.Agent != "anubis-test" {
		t.Errorf("unexpected login: %+v", login)
	}
	if len(login.Algo) != 1 || login.Algo[0] != "rx/0" {
		t.Errorf("client should only offer rx/0, got %v", login.Algo)
	}

	var job Job
	select {
	case job = <-jobs:
	case <-time.After(5 * time.Second):
		t.Fatal("OnJob never ran")
	}

	wantBlob, _ := hex.DecodeString(stratumtest.Blob(0xaa))
	if job.ID != "1" || !bytes.Equal(job.Blob, wantBlob) || job.Height != 3_000_000 || job.Nicehash {
		t.Errorf("job parsed wrong: %+v", job)
	}
	if hex.EncodeToString(job.SeedHash[:]) != stratumtest.Seed(0xaa) {
		t.Errorf("seed hash parsed wrong: %x", job.SeedHash)
	}
	if job.Target != ^uint64(0) {
		t.Errorf("easy target parsed as %x", job.Target)
	}

	if got, _ := c.Current(); got.ID != "1" {
		t.Errorf("Current returned job %q", got.ID)
	}

	conn.Notify(t, stratumtest.NewJob("2", 0xbb, stratumtest.EasyTarget))
	eventually(t, "job 2", func() bool { return currentID(c) == "2" })
}

func TestNicehashExtension(t *testing.T) {
	pool := stratumtest.New(t)
	c := startClient(t, pool, nil)

	pool.Accept(t).Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget), "algo", "nicehash")
	eventually(t, "job", func() bool { return currentID(c) == "1" })

	if job, _ := c.Current(); !job.Nicehash {
		t.Error("nicehash extension was ignored")
	}
}

func TestSubmit(t *testing.T) {
	pool := stratumtest.New(t)
	c := startClient(t, pool, nil)

	conn := pool.Accept(t)
	conn.Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
	eventually(t, "job", func() bool { return currentID(c) == "1" })

	nonce := [4]byte{0x01, 0x02, 0x03, 0x04}
	var hash [32]byte
	hash[31] = 0x7f

	if err := c.Submit("1", nonce, hash); err != nil {
		t.Fatal(err)
	}
	got := conn.ExpectSubmit(t)
	want := stratumtest.SubmitParams{
		ID:     stratumtest.SessionID,
		JobID:  "1",
		Nonce:  "01020304",
		Result: hex.EncodeToString(hash[:]),
	}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}

	t.Run("stale job", func(t *testing.T) {
		if err := c.Submit("0", nonce, hash); !errors.Is(err, ErrStaleJob) {
			t.Fatalf("want ErrStaleJob, got %v", err)
		}
		conn.ExpectSilence(t, 100*time.Millisecond)
	})
}

func TestReconnect(t *testing.T) {
	pool := stratumtest.New(t)
	c := startClient(t, pool, nil)

	conn := pool.Accept(t)
	conn.Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
	eventually(t, "job 1", func() bool { return currentID(c) == "1" })

	conn.Close()
	eventually(t, "the job to be dropped", func() bool { return currentID(c) == "" })

	if err := c.Submit("1", [4]byte{}, [32]byte{}); !errors.Is(err, ErrStaleJob) {
		t.Errorf("submit while disconnected: want ErrStaleJob, got %v", err)
	}

	pool.Accept(t).Login(t, stratumtest.NewJob("2", 0xbb, stratumtest.EasyTarget))
	eventually(t, "job 2 after reconnecting", func() bool { return currentID(c) == "2" })
}

func TestLoginRejected(t *testing.T) {
	pool := stratumtest.New(t)
	c := startClient(t, pool, nil)

	conn := pool.Accept(t)
	msg := conn.Recv(t)
	conn.Send(t, map[string]any{"id": msg.ID, "error": map[string]any{"code": -1, "message": "invalid address"}})

	pool.Accept(t).Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
	eventually(t, "job after a rejected login", func() bool { return currentID(c) == "1" })
}

func TestMalformedInput(t *testing.T) {
	badBlob := stratumtest.NewJob("bad", 0xaa, stratumtest.EasyTarget)
	badBlob.Blob = "zz"

	shortTimestamp := stratumtest.NewJob("bad", 0xaa, stratumtest.EasyTarget)
	shortTimestamp.Blob = shortTimestamp.Blob[:4] + shortTimestamp.Blob[6:] // drop a timestamp byte

	wrongAlgo := stratumtest.NewJob("bad", 0xaa, stratumtest.EasyTarget)
	wrongAlgo.Algo = "rx/wow"

	badTarget := stratumtest.NewJob("bad", 0xaa, "00000000")

	// Bad jobs leave the session up without a job to hand out.
	for _, tt := range []struct {
		name string
		job  stratumtest.Job
	}{
		{"blob is not hex", badBlob},
		{"nonce not at offset 39", shortTimestamp},
		{"not rx/0", wrongAlgo},
		{"zero target", badTarget},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pool := stratumtest.New(t)
			c := startClient(t, pool, nil)

			conn := pool.Accept(t)
			conn.Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
			eventually(t, "job 1", func() bool { return currentID(c) == "1" })

			conn.Notify(t, tt.job)
			eventually(t, "the bad job to clear the current one", func() bool { return currentID(c) == "" })

			conn.Notify(t, stratumtest.NewJob("2", 0xbb, stratumtest.EasyTarget))
			eventually(t, "the next good job on the same session", func() bool { return currentID(c) == "2" })
		})
	}

	// Broken framing ends the session, and the client logs in again.
	for _, tt := range []struct {
		name string
		line string
	}{
		{"not JSON", "this is not json"},
		{"oversized line", `{"method":"job","params":"` + strings.Repeat("a", maxLineSize) + `"}`},
		{"id of the wrong type", `{"id":"one","result":{}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			pool := stratumtest.New(t)
			c := startClient(t, pool, nil)

			conn := pool.Accept(t)
			conn.Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
			eventually(t, "job 1", func() bool { return currentID(c) == "1" })

			conn.SendLine(t, tt.line)

			pool.Accept(t).Login(t, stratumtest.NewJob("2", 0xbb, stratumtest.EasyTarget))
			eventually(t, "job 2 after reconnecting", func() bool { return currentID(c) == "2" })
		})
	}

	t.Run("login without a job", func(t *testing.T) {
		pool := stratumtest.New(t)
		c := startClient(t, pool, nil)

		conn := pool.Accept(t)
		msg := conn.Recv(t)
		conn.Send(t, map[string]any{"id": msg.ID, "result": map[string]any{"id": "s", "status": "OK"}})

		pool.Accept(t).Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
		eventually(t, "job after a bad login reply", func() bool { return currentID(c) == "1" })
	})
}

func TestParseTarget(t *testing.T) {
	for _, tt := range []struct {
		in   string
		want uint64
		ok   bool
	}{
		{"ffffffff", ^uint64(0), true},
		// xmrig's compact target for difficulty 120000.
		{"b88d0000", ^uint64(0) / (0xFFFFFFFF / 0x8db8), true},
		{"0100000000000000", 1, true},
		{"00000000", 0, false},
		{"0000000000000000", 0, false},
		{"ffff", 0, false},
		{"not hex!", 0, false},
	} {
		t.Run(tt.in, func(t *testing.T) {
			got, err := parseTarget(tt.in)
			if (err == nil) != tt.ok {
				t.Fatalf("err = %v, want ok = %v", err, tt.ok)
			}
			if got != tt.want {
				t.Errorf("got %x, want %x", got, tt.want)
			}
		})
	}
}
