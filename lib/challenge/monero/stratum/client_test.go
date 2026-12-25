package stratum

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/lib/challenge/monero/stratum/stratumtest"
)

const testLogin = "WALLET-PLACEHOLDER"

func startClient(t *testing.T, pool *stratumtest.Pool, onJob func(Job)) *Client {
	t.Helper()
	return runClient(t, Config{Addr: pool.Addr(), Login: testLogin, Agent: "anubis-test", OnJob: onJob}, slog.New(slog.DiscardHandler))
}

// runClient runs a client with short reconnect pauses until the test ends.
func runClient(t *testing.T, cfg Config, lg *slog.Logger) *Client {
	t.Helper()

	cfg.MinBackoff = 10 * time.Millisecond
	cfg.MaxBackoff = 50 * time.Millisecond
	c := New(cfg, lg)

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

	job, _ := c.Current()
	if err := c.Submit(job.SeedHash, mined(job, nonce), hash); err != nil {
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

	other := job
	other.Blob = slices.Clone(job.Blob)
	other.Blob[0] ^= 1
	for _, tt := range []struct {
		name  string
		seed  [32]byte
		input []byte
	}{
		{"other blob", job.SeedHash, mined(other, nonce)},
		{"other seed", [32]byte{1}, mined(job, nonce)},
		{"short blob", job.SeedHash, mined(job, nonce)[:NonceEnd]},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := c.Submit(tt.seed, tt.input, hash); !errors.Is(err, ErrStaleJob) {
				t.Fatalf("want ErrStaleJob, got %v", err)
			}
			conn.ExpectSilence(t, 100*time.Millisecond)
		})
	}
}

// mined returns job's blob with nonce filled in, as a miner hashes it.
func mined(job Job, nonce [4]byte) []byte {
	input := slices.Clone(job.Blob)
	copy(input[NonceOffset:], nonce[:])
	return input
}

// A new session can reuse a job ID for other work. A share for the old work
// must not go out under it.
func TestSubmitAfterReconnectWithTheSameJobID(t *testing.T) {
	pool := stratumtest.New(t)
	c := startClient(t, pool, nil)

	first := pool.Accept(t)
	first.Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
	eventually(t, "job 1", func() bool { return currentID(c) == "1" })
	old, _ := c.Current()

	first.Close()
	eventually(t, "the job to be dropped", func() bool { return currentID(c) == "" })
	second := pool.Accept(t)
	second.Login(t, stratumtest.NewJob("1", 0xbb, stratumtest.EasyTarget))
	eventually(t, "job 1 in the new session", func() bool { return currentID(c) == "1" })

	if err := c.Submit(old.SeedHash, mined(old, [4]byte{}), [32]byte{}); !errors.Is(err, ErrStaleJob) {
		t.Errorf("want ErrStaleJob, got %v", err)
	}
	second.ExpectSilence(t, 200*time.Millisecond)

	// The new session's own work still goes out.
	job, _ := c.Current()
	if err := c.Submit(job.SeedHash, mined(job, [4]byte{}), [32]byte{}); err != nil {
		t.Fatal(err)
	}
	if got := second.ExpectSubmit(t); got.JobID != "1" {
		t.Errorf("submitted to job %q", got.JobID)
	}
}

// With nicehash the pool picks the nonce's top byte, so a share whose top
// byte differs from the job's is not the job's work.
func TestSubmitNicehashTopByte(t *testing.T) {
	pool := stratumtest.New(t)
	c := startClient(t, pool, nil)

	job := stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget)
	job.Blob = job.Blob[:2*(NonceEnd-1)] + "5a" + job.Blob[2*NonceEnd:]
	conn := pool.Accept(t)
	conn.Login(t, job, "nicehash")
	eventually(t, "job 1", func() bool { return currentID(c) == "1" })
	cur, _ := c.Current()

	if err := c.Submit(cur.SeedHash, mined(cur, [4]byte{1, 2, 3, 0x5b}), [32]byte{}); !errors.Is(err, ErrStaleJob) {
		t.Errorf("another top byte: want ErrStaleJob, got %v", err)
	}
	if err := c.Submit(cur.SeedHash, mined(cur, [4]byte{1, 2, 3, 0x5a}), [32]byte{}); err != nil {
		t.Fatal(err)
	}
	if got := conn.ExpectSubmit(t); got.Nonce != "0102035a" {
		t.Errorf("submitted nonce %s", got.Nonce)
	}
}

func TestReconnect(t *testing.T) {
	pool := stratumtest.New(t)
	c := startClient(t, pool, nil)

	conn := pool.Accept(t)
	conn.Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
	eventually(t, "job 1", func() bool { return currentID(c) == "1" })
	old, _ := c.Current()

	conn.Close()
	eventually(t, "the job to be dropped", func() bool { return currentID(c) == "" })

	if err := c.Submit(old.SeedHash, mined(old, [4]byte{}), [32]byte{}); !errors.Is(err, ErrStaleJob) {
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

// A pool that keeps talking but never answers the login must not hold the
// session open: the whole login has one deadline.
func TestLoginDeadline(t *testing.T) {
	pool := stratumtest.New(t)
	c := runClient(t, Config{Addr: pool.Addr(), Login: testLogin, LoginTimeout: 300 * time.Millisecond}, slog.New(slog.DiscardHandler))

	conn := pool.Accept(t)
	conn.Recv(t)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				if conn.Write(map[string]any{"jsonrpc": "2.0", "method": "chatter", "params": map[string]any{}}) != nil {
					return
				}
			}
		}
	}()

	start := time.Now()
	pool.Accept(t).Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
	if waited := time.Since(start); waited > 3*time.Second {
		t.Errorf("the client gave up on the login after %v, want about 300ms", waited)
	}
	eventually(t, "job after the second login", func() bool { return currentID(c) == "1" })
}

// Shares belong to the session that accepted them. Shares still queued when
// it ends must not reach the next session, even for a job with the same ID.
func TestSharesDieWithTheirSession(t *testing.T) {
	pool := stratumtest.New(t)
	var client atomic.Pointer[Client]
	var sessions, accepted atomic.Int32
	client.Store(startClient(t, pool, func(job Job) {
		if sessions.Add(1) > 1 {
			return
		}
		// The first session's writer has not started yet, so these wait in
		// its queue.
		for i := range submitQueue {
			if client.Load().Submit(job.SeedHash, mined(job, [4]byte{byte(i)}), [32]byte{}) == nil {
				accepted.Add(1)
			}
		}
	}))
	c := client.Load()

	first := pool.Accept(t)
	msg := first.Recv(t)
	login, err := json.Marshal(map[string]any{"id": msg.ID, "jsonrpc": "2.0", "result": map[string]any{
		"id": stratumtest.SessionID, "status": "OK", "job": stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget),
	}})
	if err != nil {
		t.Fatal(err)
	}
	// One write, so the session ends right after the login.
	first.SendLine(t, string(login)+"\nnot json, which ends the session")

	second := pool.Accept(t)
	second.Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
	eventually(t, "job 1 in the second session", func() bool { return currentID(c) == "1" })
	if accepted.Load() == 0 {
		t.Fatal("the first session accepted no share, so this test proves nothing")
	}
	second.ExpectSilence(t, 300*time.Millisecond)
}

// Pools echo the login and password in error messages. Neither may reach
// the log.
func TestSecretsStayOutOfLogs(t *testing.T) {
	const wallet = "4WALLET-PLACEHOLDER-THAT-MUST-NOT-BE-LOGGED"
	const password = "hunter2-must-not-be-logged"

	var logs syncBuffer
	pool := stratumtest.New(t)
	c := runClient(t, Config{Addr: pool.Addr(), Login: wallet, Password: password}, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))

	conn := pool.Accept(t)
	msg := conn.Recv(t)
	conn.Send(t, map[string]any{"id": msg.ID, "error": map[string]any{"code": -1, "message": "bad login " + wallet + " with password " + password}})

	conn = pool.Accept(t)
	conn.Login(t, stratumtest.NewJob("1", 0xaa, stratumtest.EasyTarget))
	eventually(t, "job 1", func() bool { return currentID(c) == "1" })
	job, _ := c.Current()
	if err := c.Submit(job.SeedHash, mined(job, [4]byte{}), [32]byte{}); err != nil {
		t.Fatal(err)
	}
	msg = conn.Recv(t)
	conn.Send(t, map[string]any{"id": msg.ID, "error": map[string]any{"code": -1, "message": "low difficulty share from " + wallet}})
	badJob := stratumtest.NewJob("2", 0xbb, stratumtest.EasyTarget)
	badJob.Algo = wallet
	conn.Notify(t, badJob)
	eventually(t, "the bad job to be logged", func() bool { return strings.Contains(logs.String(), "can't be mined") })

	out := logs.String()
	for _, want := range []string{"bad login", "low difficulty share from"} {
		if !strings.Contains(out, want) {
			t.Errorf("the log lacks %q, so this test proves nothing:\n%s", want, out)
		}
	}
	for _, secret := range []string{wallet, password} {
		if strings.Contains(out, secret) {
			t.Errorf("the log contains %q:\n%s", secret, out)
		}
	}
}

// syncBuffer is a bytes.Buffer that goroutines can write at once.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
