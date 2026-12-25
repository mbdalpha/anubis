package stratum

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	ErrStaleJob     = errors.New("stratum: job is no longer current")
	ErrQueueFull    = errors.New("stratum: submit queue is full")
	ErrLoginFailed  = errors.New("stratum: pool rejected login")
	ErrLineTooLong  = errors.New("stratum: pool sent an oversized message")
	ErrBadMessage   = errors.New("stratum: pool sent a malformed message")
	ErrPoolTimedOut = errors.New("stratum: pool went quiet")

	shares = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "anubis_monero_pool_shares_total",
		Help: "Shares sent to the Monero pool, by the pool's verdict",
	}, []string{"result"})
	connected = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "anubis_monero_pool_connected",
		Help: "Whether a Monero pool session is logged in",
	})
)

const (
	dialTimeout    = 10 * time.Second
	writeTimeout   = 10 * time.Second
	loginTimeout   = 30 * time.Second
	idleTimeout    = 10 * time.Minute
	keepalivePause = time.Minute
	maxLineSize    = 64 << 10
	submitQueue    = 64
)

// Config says which pool to mine for and how.
type Config struct {
	Addr     string
	TLS      bool
	Login    string
	Password string
	Agent    string

	// TLSConfig overrides the default of the system roots and Addr's host name.
	TLSConfig *tls.Config

	// OnJob runs on the client's goroutine for every new job.
	OnJob func(Job)

	// MinBackoff and MaxBackoff bound the pause between reconnects. Zero
	// values mean one second and one minute.
	MinBackoff, MaxBackoff time.Duration
}

// Client keeps one pool session open and tracks the pool's current job.
type Client struct {
	cfg     Config
	lg      *slog.Logger
	submits chan submission

	mu  sync.Mutex
	job *Job
}

type submission struct {
	jobID string
	nonce [4]byte
	hash  [32]byte
}

func New(cfg Config, lg *slog.Logger) *Client {
	if cfg.MinBackoff == 0 {
		cfg.MinBackoff = time.Second
	}
	if cfg.MaxBackoff == 0 {
		cfg.MaxBackoff = time.Minute
	}
	return &Client{
		cfg:     cfg,
		lg:      lg.With("pool", cfg.Addr),
		submits: make(chan submission, submitQueue),
	}
}

// Current returns the pool's current job. It is false while there is no
// session or the pool's last job could not be parsed. Callers must not modify
// the job's Blob.
func (c *Client) Current() (Job, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.job == nil {
		return Job{}, false
	}
	return *c.job, true
}

func (c *Client) setJob(job *Job) {
	c.mu.Lock()
	c.job = job
	c.mu.Unlock()

	if job != nil && c.cfg.OnJob != nil {
		c.cfg.OnJob(*job)
	}
}

// Submit queues a share for the current job without waiting for the pool.
func (c *Client) Submit(jobID string, nonce [4]byte, hash [32]byte) error {
	if job, ok := c.Current(); !ok || job.ID != jobID {
		return ErrStaleJob
	}
	select {
	case c.submits <- submission{jobID: jobID, nonce: nonce, hash: hash}:
		return nil
	default:
		return ErrQueueFull
	}
}

// Run keeps a pool session open until ctx ends, reconnecting with backoff.
func (c *Client) Run(ctx context.Context) {
	backoff := c.cfg.MinBackoff
	for {
		loggedIn, err := c.session(ctx)
		c.setJob(nil)
		connected.Set(0)
		if ctx.Err() != nil {
			return
		}
		if loggedIn {
			backoff = c.cfg.MinBackoff
		}

		pause := backoff/2 + rand.N(backoff/2+1)
		c.lg.Warn("monero pool session ended, reconnecting", "err", err, "in", pause)
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
		backoff = min(backoff*2, c.cfg.MaxBackoff)
	}
}

type request struct {
	ID      uint64 `json:"id"`
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type message struct {
	ID     uint64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

type rpcError struct {
	Message string `json:"message"`
	Code    int    `json:"code"`
}

type loginResult struct {
	Job        *wireJob `json:"job"`
	ID         string   `json:"id"`
	Status     string   `json:"status"`
	Extensions []string `json:"extensions"`
}

// conn is one pool session. Only the session's goroutines touch it.
type conn struct {
	net.Conn
	rd     *bufio.Reader
	wmu    sync.Mutex
	nextID uint64
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{Timeout: dialTimeout}
	if !c.cfg.TLS {
		return d.DialContext(ctx, "tcp", c.cfg.Addr)
	}

	tc := c.cfg.TLSConfig
	if tc == nil {
		host, _, err := net.SplitHostPort(c.cfg.Addr)
		if err != nil {
			return nil, err
		}
		tc = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	}
	return (&tls.Dialer{NetDialer: d, Config: tc}).DialContext(ctx, "tcp", c.cfg.Addr)
}

func (s *conn) call(method string, params any) (uint64, error) {
	s.wmu.Lock()
	defer s.wmu.Unlock()

	s.nextID++
	buf, err := json.Marshal(request{ID: s.nextID, JSONRPC: "2.0", Method: method, Params: params})
	if err != nil {
		return 0, err
	}
	if err := s.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return 0, err
	}
	_, err = s.Write(append(buf, '\n'))
	return s.nextID, err
}

func (s *conn) read(timeout time.Duration) (message, error) {
	if err := s.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return message{}, err
	}
	line, err := s.rd.ReadSlice('\n')
	switch {
	case errors.Is(err, bufio.ErrBufferFull):
		return message{}, ErrLineTooLong
	case errors.Is(err, os.ErrDeadlineExceeded):
		return message{}, ErrPoolTimedOut
	case err != nil:
		return message{}, err
	}

	var msg message
	if err := json.Unmarshal(line, &msg); err != nil {
		return message{}, fmt.Errorf("%w: %w", ErrBadMessage, err)
	}
	return msg, nil
}

// session runs one connection from dial to disconnect. loggedIn reports
// whether the pool accepted the login, which resets the reconnect backoff.
func (c *Client) session(ctx context.Context) (loggedIn bool, err error) {
	nc, err := c.dial(ctx)
	if err != nil {
		return false, err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Closing the connection is what unblocks a pending read.
	stop := context.AfterFunc(ctx, func() { nc.Close() })
	defer stop()
	defer nc.Close()

	s := &conn{Conn: nc, rd: bufio.NewReaderSize(nc, maxLineSize)}

	password := c.cfg.Password
	if password == "" {
		password = "x"
	}
	loginID, err := s.call("login", map[string]any{
		"login": c.cfg.Login,
		"pass":  password,
		"agent": c.cfg.Agent,
		"algo":  []string{"rx/0"},
	})
	if err != nil {
		return false, err
	}

	var login loginResult
	for {
		msg, err := s.read(loginTimeout)
		if err != nil {
			return false, err
		}
		if msg.ID != loginID {
			continue
		}
		if msg.Error != nil {
			return false, fmt.Errorf("%w: %s", ErrLoginFailed, msg.Error.Message)
		}
		if err := json.Unmarshal(msg.Result, &login); err != nil || login.ID == "" || login.Job == nil {
			return false, fmt.Errorf("%w: login result", ErrBadMessage)
		}
		break
	}

	nicehash := slices.Contains(login.Extensions, "nicehash")
	c.handleJob(*login.Job, nicehash)
	connected.Set(1)

	go c.write(ctx, cancel, s, login.ID, slices.Contains(login.Extensions, "keepalive"))

	for {
		msg, err := s.read(idleTimeout)
		if err != nil {
			return true, err
		}

		switch {
		case msg.Method == "job":
			var wj wireJob
			if err := json.Unmarshal(msg.Params, &wj); err != nil {
				c.lg.Debug("pool sent an unreadable job", "err", err)
				c.setJob(nil)
				continue
			}
			c.handleJob(wj, nicehash)
		case msg.Method != "":
			c.lg.Debug("ignoring pool notification", "method", msg.Method)
		default:
			c.handleReply(msg)
		}
	}
}

func (c *Client) handleJob(wj wireJob, nicehash bool) {
	job, err := wj.parse(nicehash)
	if err != nil {
		c.lg.Debug("pool sent a job that can't be mined", "err", err)
		c.setJob(nil)
		return
	}
	c.setJob(&job)
}

// handleReply records the pool's verdict on a share. Keepalive replies have a
// status other than OK, so only share verdicts are counted.
func (c *Client) handleReply(msg message) {
	if msg.Error != nil {
		shares.WithLabelValues("rejected").Inc()
		c.lg.Debug("pool rejected share", "id", msg.ID, "code", msg.Error.Code, "reason", msg.Error.Message)
		return
	}
	var result struct {
		Status string `json:"status"`
	}
	if json.Unmarshal(msg.Result, &result) == nil && result.Status == "OK" {
		shares.WithLabelValues("accepted").Inc()
		c.lg.Debug("pool accepted share", "id", msg.ID)
	}
}

// write sends queued shares and keepalives until the session ends.
func (c *Client) write(ctx context.Context, cancel context.CancelFunc, s *conn, session string, keepalive bool) {
	defer cancel()

	var tick <-chan time.Time
	if keepalive {
		t := time.NewTicker(keepalivePause)
		defer t.Stop()
		tick = t.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			if _, err := s.call("keepalived", map[string]string{"id": session}); err != nil {
				return
			}
		case sub := <-c.submits:
			if job, ok := c.Current(); !ok || job.ID != sub.jobID {
				continue
			}
			if _, err := s.call("submit", map[string]string{
				"id":     session,
				"job_id": sub.jobID,
				"nonce":  hex.EncodeToString(sub.nonce[:]),
				"result": hex.EncodeToString(sub.hash[:]),
			}); err != nil {
				return
			}
			shares.WithLabelValues("submitted").Inc()
		}
	}
}
