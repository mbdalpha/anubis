// Package stratumtest is an in-process fake Monero pool for tests. It never
// talks to a real pool.
package stratumtest

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

const timeout = 10 * time.Second

// Job is a job as the pool sends it.
type Job struct {
	Blob     string `json:"blob"`
	JobID    string `json:"job_id"`
	Target   string `json:"target"`
	SeedHash string `json:"seed_hash"`
	Algo     string `json:"algo,omitempty"`
	Height   uint64 `json:"height"`
}

// EasyTarget makes every hash a valid share.
const EasyTarget = "ffffffff"

// HardTarget makes no hash a valid share in practice.
const HardTarget = "01000000"

// Now is the timestamp in every blob that Blob returns: when the test binary
// started, so that blobs with the same fill are the same work.
var Now = time.Now().Truncate(time.Second)

// Blob returns a 76-byte hashing blob, shaped like a real block header, whose
// previous-block hash and merkle root are made of fill.
func Blob(fill byte) string {
	return BlobAt(fill, Now)
}

// BlobAt is Blob with the block timestamp ts.
func BlobAt(fill byte, ts time.Time) string {
	var b bytes.Buffer
	b.Write([]byte{0x10, 0x10}) // major and minor version
	b.Write(binary.AppendUvarint(nil, uint64(ts.Unix())))
	b.Write(bytes.Repeat([]byte{fill}, 32)) // previous block hash
	b.Write([]byte{0, 0, 0, 0})             // nonce
	b.Write(bytes.Repeat([]byte{fill ^ 0xff}, 32))
	b.WriteByte(0x05) // transaction count
	return hex.EncodeToString(b.Bytes())
}

// Seed returns a seed hash made of fill.
func Seed(fill byte) string {
	return hex.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

// NewJob returns a valid job.
func NewJob(id string, fill byte, target string) Job {
	return Job{Blob: Blob(fill), JobID: id, Target: target, SeedHash: Seed(fill), Algo: "rx/0", Height: 3_000_000}
}

// Pool accepts connections on a loopback port.
type Pool struct {
	ln    net.Listener
	conns chan *Conn
	done  chan struct{}
}

func New(t *testing.T) *Pool {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &Pool{ln: ln, conns: make(chan *Conn, 16), done: make(chan struct{})}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			p.conns <- &Conn{nc: nc, rd: bufio.NewReader(nc)}
		}
	}()

	t.Cleanup(func() {
		close(p.done)
		ln.Close()
		for {
			select {
			case c := <-p.conns:
				c.Close()
			default:
				return
			}
		}
	})
	return p
}

func (p *Pool) Addr() string { return p.ln.Addr().String() }

// Close stops accepting connections, as if the pool went down.
func (p *Pool) Close() { p.ln.Close() }

// Accept waits for the next client connection.
func (p *Pool) Accept(t *testing.T) *Conn {
	t.Helper()
	select {
	case c := <-p.conns:
		t.Cleanup(c.Close)
		return c
	case <-time.After(timeout):
		t.Fatal("no client connected to the fake pool")
		return nil
	}
}

// Serve answers every connection in the background until the test ends. It
// accepts each login with job and every share, and reports shares on the
// returned channel.
func (p *Pool) Serve(job Job) <-chan SubmitParams {
	shares := make(chan SubmitParams, 16)
	go func() {
		for {
			select {
			case <-p.done:
				return
			case c := <-p.conns:
				go c.serve(job, shares, p.done)
			}
		}
	}()
	return shares
}

func (c *Conn) serve(job Job, shares chan<- SubmitParams, done <-chan struct{}) {
	defer c.Close()
	go func() {
		<-done
		c.Close()
	}()

	if _, err := c.ServeLogin(job); err != nil {
		return
	}
	for {
		msg, err := c.Read(time.Hour)
		if err != nil {
			return
		}
		status := "KEEPALIVED"
		if msg.Method == "submit" {
			var params SubmitParams
			if json.Unmarshal(msg.Params, &params) == nil {
				select {
				case shares <- params:
				default:
				}
			}
			status = "OK"
		}
		if c.Write(map[string]any{"id": msg.ID, "jsonrpc": "2.0", "error": nil, "result": map[string]string{"status": status}}) != nil {
			return
		}
	}
}

// Message is a request from the client.
type Message struct {
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

// LoginParams are the client's login credentials.
type LoginParams struct {
	Login string   `json:"login"`
	Pass  string   `json:"pass"`
	Agent string   `json:"agent"`
	Algo  []string `json:"algo"`
}

// SubmitParams describe a submitted share.
type SubmitParams struct {
	ID     string `json:"id"`
	JobID  string `json:"job_id"`
	Nonce  string `json:"nonce"`
	Result string `json:"result"`
}

// SessionID is what the fake pool calls every session.
const SessionID = "fake-session"

// Conn is one client connection to the fake pool.
type Conn struct {
	nc net.Conn
	rd *bufio.Reader
}

func (c *Conn) Close() { c.nc.Close() }

// Read returns the next request, or an error after timeout.
func (c *Conn) Read(timeout time.Duration) (Message, error) {
	if err := c.nc.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return Message{}, err
	}
	line, err := c.rd.ReadBytes('\n')
	if err != nil {
		return Message{}, err
	}
	var msg Message
	err = json.Unmarshal(line, &msg)
	return msg, err
}

// Write sends one line of JSON.
func (c *Conn) Write(v any) error {
	buf, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteLine(string(buf))
}

// WriteLine sends raw bytes followed by a newline.
func (c *Conn) WriteLine(line string) error {
	if err := c.nc.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	_, err := c.nc.Write([]byte(line + "\n"))
	return err
}

// Recv returns the next request.
func (c *Conn) Recv(t *testing.T) Message {
	t.Helper()
	msg, err := c.Read(timeout)
	if err != nil {
		t.Fatalf("fake pool: reading request: %v", err)
	}
	return msg
}

// Send writes v as one line of JSON.
func (c *Conn) Send(t *testing.T, v any) {
	t.Helper()
	if err := c.Write(v); err != nil {
		t.Fatalf("fake pool: writing: %v", err)
	}
}

// SendLine writes raw bytes, for malformed input.
func (c *Conn) SendLine(t *testing.T, line string) {
	t.Helper()
	if err := c.WriteLine(line); err != nil {
		t.Fatalf("fake pool: writing: %v", err)
	}
}

// Login reads the login request and accepts it with job.
func (c *Conn) Login(t *testing.T, job Job, extensions ...string) LoginParams {
	t.Helper()
	params, err := c.ServeLogin(job, extensions...)
	if err != nil {
		t.Fatalf("fake pool: %v", err)
	}
	return params
}

// ServeLogin is Login for goroutines that can't call t.Fatal.
func (c *Conn) ServeLogin(job Job, extensions ...string) (LoginParams, error) {
	msg, err := c.Read(timeout)
	if err != nil {
		return LoginParams{}, err
	}
	if msg.Method != "login" {
		return LoginParams{}, errors.New("first request was " + msg.Method + ", not login")
	}
	var params LoginParams
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		return LoginParams{}, err
	}
	return params, c.Write(map[string]any{
		"id":      msg.ID,
		"jsonrpc": "2.0",
		"error":   nil,
		"result": map[string]any{
			"id":         SessionID,
			"job":        job,
			"status":     "OK",
			"extensions": extensions,
		},
	})
}

// Notify pushes a new job.
func (c *Conn) Notify(t *testing.T, job Job) {
	t.Helper()
	c.Send(t, map[string]any{"jsonrpc": "2.0", "method": "job", "params": job})
}

// ExpectSubmit reads the next request, which must be a share, and accepts it.
func (c *Conn) ExpectSubmit(t *testing.T) SubmitParams {
	t.Helper()
	msg := c.Recv(t)
	if msg.Method != "submit" {
		t.Fatalf("fake pool: got %q, want submit", msg.Method)
	}
	var params SubmitParams
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		t.Fatal(err)
	}
	c.Send(t, map[string]any{"id": msg.ID, "jsonrpc": "2.0", "error": nil, "result": map[string]string{"status": "OK"}})
	return params
}

// ExpectSilence fails if the client sends anything within d.
func (c *Conn) ExpectSilence(t *testing.T, d time.Duration) {
	t.Helper()
	msg, err := c.Read(d)
	if err == nil {
		t.Fatalf("fake pool: want no request, got %q", msg.Method)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("fake pool: connection failed while waiting: %v", err)
	}
}
