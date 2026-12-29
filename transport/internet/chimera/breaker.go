package chimera

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	randv2 "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/transport/internet/stat"
	chimerah2 "golang.org/x/net/http2/chimera"
)

const (
	breakerMinChunk   = 8192
	breakerMaxChunk   = 11264
	breakerWindow     = 8
	breakerIdle       = 20 * time.Second
	breakerBurst      = 3 * time.Second
	breakerIdleExpiry = 60 * time.Second
)

// breakerRead waits for the first byte, then fills a bounded batch for up to 5–15 ms.
func breakerRead(conn net.Conn, maxSize int) ([]byte, error) {
	b := make([]byte, maxSize)
	n, err := conn.Read(b)
	if err != nil || n == len(b) {
		return b[:n], err
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(5+randv2.IntN(11)) * time.Millisecond))
	defer conn.SetReadDeadline(time.Time{})
	extra, err := io.ReadFull(conn, b[n:])
	if e, ok := err.(net.Error); ok && e.Timeout() {
		err = nil
	}
	return b[:n+extra], err
}

type breakerClient struct {
	cfg       *Config
	url       url.URL
	authority string
	dial      func(context.Context) (net.Conn, error)
	h2        *chimerah2.Transport
	maxWindow int
	// Only the look-ahead upload has a predecessor. Never post seq+1
	// before the 204 for seq, including when that response was lost.
	previousUpload <-chan struct{}
}

var errResumeOnlyDial = errors.New("chimera-16kb: resume-only dial failed")

func (c breakerClient) request(parent context.Context, timeout time.Duration, method string, query url.Values, body []byte) ([]byte, int, bool, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	conn, err := c.dial(ctx)
	if err != nil {
		if c.cfg.GetRoute12().GetDirect() == route12DirectResumeOnly {
			// dialResumed owns the single refresh attempt. Do not retry
			// failed authentication as a lost HTTP chunk.
			err = fmt.Errorf("%w: %w", errResumeOnlyDial, err)
		}
		return nil, 0, false, err
	}
	defer conn.Close()
	if c.previousUpload != nil {
		// The preceding chunk owns its own bounded retries. Waiting for
		// its ACK must not consume this chunk's HTTP attempt budget.
		cancel()
		select {
		case <-parent.Done():
			return nil, 0, false, parent.Err()
		case <-c.previousUpload:
		}
		ctx, cancel = context.WithTimeout(parent, timeout)
		defer cancel()
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	cc, err := c.h2.NewClientConn(conn)
	if err != nil {
		return nil, 0, false, err
	}
	u := c.url
	q := u.Query()
	for k, values := range query {
		q[k] = values
	}
	u.RawQuery = q.Encode()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return nil, 0, false, err
	}
	req.Host = c.authority
	applyRequestHeaders(req, c.cfg)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		return nil, 0, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return nil, resp.StatusCode, false, fmt.Errorf("chimera-16kb: unexpected HTTP status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, breakerMaxChunk+1))
	if len(data) > breakerMaxChunk {
		return nil, resp.StatusCode, false, errors.New("chimera-16kb: oversized response")
	}
	if err != nil {
		return nil, 0, false, err
	}
	return data, resp.StatusCode, resp.Header.Get("X-Chimera-EOF") == "1", nil
}

func (c breakerClient) open(ctx context.Context) (stat.Connection, error) {
	var key [16]byte
	if _, err := cryptorand.Read(key[:]); err != nil {
		return nil, err
	}
	id := hex.EncodeToString(key[:])
	q := url.Values{"hray16": {id}, "op": {"open"}}
	_, status, _, err := c.retry(ctx, 5*time.Second, http.MethodPost, q, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusNoContent {
		return nil, fmt.Errorf("chimera-16kb open: unexpected HTTP status %d", status)
	}
	session, cancel := context.WithCancel(context.WithoutCancel(ctx))
	app, worker := net.Pipe()
	context.AfterFunc(session, func() {
		_ = worker.Close()
		q := url.Values{"hray16": {id}, "op": {"close"}}
		_, _, _, _ = c.request(context.WithoutCancel(ctx), 2*time.Second, http.MethodPost, q, nil)
	})
	go func() {
		defer cancel()
		c.upload(session, worker, id)
	}()
	go func() {
		defer cancel()
		c.download(session, worker, id)
	}()
	return stat.Connection(&splitConn{reader: app, writer: app, cancel: cancel,
		remote: app.RemoteAddr(), local: app.LocalAddr()}), nil
}

func (c breakerClient) retry(ctx context.Context, timeout time.Duration, method string, q url.Values, body []byte) ([]byte, int, bool, error) {
	var err error
	for range 3 {
		var data []byte
		var status int
		var eof bool
		data, status, eof, err = c.request(ctx, timeout, method, q, body)
		if err == nil || status != 0 || ctx.Err() != nil || errors.Is(err, errResumeOnlyDial) {
			return data, status, eof, err
		}
	}
	return nil, 0, false, err
}

func (c breakerClient) upload(ctx context.Context, conn net.Conn, id string) {
	if c.cfg.BreakerPipeline {
		c.pipelineUpload(ctx, conn, id)
		return
	}
	for seq := uint64(0); ; seq++ {
		b, err := breakerRead(conn, breakerMaxChunk)
		if len(b) > 0 && !c.sendChunk(ctx, id, seq, b) {
			return
		}
		if err != nil {
			return
		}
	}
}

func (c breakerClient) sendChunk(ctx context.Context, id string, seq uint64, b []byte) bool {
	q := url.Values{"hray16": {id}, "op": {"up"}, "seq": {strconv.FormatUint(seq, 10)}}
	_, status, _, err := c.retry(ctx, 5*time.Second, http.MethodPost, q, b)
	return err == nil && status == http.StatusNoContent
}

// Overlap TCP+TLS with the preceding chunk, but keep the one-unacked-POST
// contract of old listeners. Two slots bound both memory and handshakes.
// No speculative dial without a payload, even during long idle periods.
func (c breakerClient) pipelineUpload(ctx context.Context, conn net.Conn, id string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// A failed sender must also interrupt a blocked read of the next chunk.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	slots := make(chan struct{}, 2)
	for seq := uint64(0); ; seq++ {
		select {
		case <-ctx.Done():
			return
		case slots <- struct{}{}:
		}
		b, err := breakerRead(conn, breakerMaxChunk)
		if len(b) > 0 {
			ack := make(chan struct{})
			go func(sender breakerClient, seq uint64) {
				defer func() { <-slots }()
				if !sender.sendChunk(ctx, id, seq, b) {
					cancel()
					return
				}
				close(ack)
			}(c, seq)
			c.previousUpload = ack
		}
		if err != nil {
			if c.previousUpload != nil {
				select {
				case <-c.previousUpload:
				case <-ctx.Done():
				}
			}
			return
		}
	}
}

func (c breakerClient) download(ctx context.Context, conn net.Conn, id string) {
	type result struct {
		seq  uint64
		data []byte
		eof  bool
		err  error
	}
	results := make(chan result, breakerWindow)
	pending := make(map[uint64]result, breakerWindow)
	running := make(map[uint64]bool, breakerWindow)
	window := 1
	var next uint64
	for {
		for seq := next; seq < next+uint64(window); seq++ {
			if _, buffered := pending[seq]; buffered || running[seq] {
				continue
			}
			running[seq] = true
			go func(seq, ack uint64, active bool) {
				q := url.Values{"hray16": {id}, "op": {"down"}, "seq": {strconv.FormatUint(seq, 10)}, "ack": {strconv.FormatUint(ack, 10)}}
				wait := breakerIdle
				if active {
					wait = breakerBurst
					q.Set("active", "1")
				}
				data, _, eof, err := c.retry(ctx, wait+2*time.Second, http.MethodGet, q, nil)
				select {
				case results <- result{seq, data, eof, err}:
				case <-ctx.Done():
				}
			}(seq, next, window > 1)
		}
		select {
		case <-ctx.Done():
			return
		case part := <-results:
			delete(running, part.seq)
			if part.err != nil {
				return
			}
			if len(part.data) == 0 && !part.eof {
				window = 1
				continue
			}
			pending[part.seq] = part
			for {
				part, ok := pending[next]
				if !ok {
					break
				}
				delete(pending, next)
				if len(part.data) > 0 {
					if _, err := conn.Write(part.data); err != nil {
						return
					}
				}
				if part.eof {
					return
				}
				next++
				if len(part.data) > 4096 {
					window = c.maxWindow
				}
			}
		}
	}
}

type breakerChunk struct {
	data []byte
	eof  bool
}

type breakerSession struct {
	worker net.Conn
	touch  atomic.Int64
	done   chan struct{}

	upMu   sync.Mutex
	nextUp uint64

	downMu   sync.Mutex
	changed  chan struct{}
	chunks   [breakerWindow]breakerChunk
	nextDown uint64
	ack      uint64
	eof      bool
}

func (s *breakerSession) notify() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *breakerSession) produce() {
	for {
		s.downMu.Lock()
		for s.nextDown-s.ack >= breakerWindow {
			wait := s.changed
			s.downMu.Unlock()
			select {
			case <-wait:
			case <-s.done:
				return
			}
			s.downMu.Lock()
		}
		s.downMu.Unlock()
		data, err := breakerRead(s.worker, breakerMinChunk+randv2.IntN(breakerMaxChunk-breakerMinChunk+1))
		s.downMu.Lock()
		s.chunks[s.nextDown%breakerWindow] = breakerChunk{data, err != nil}
		s.nextDown++
		s.eof = err != nil
		s.notify()
		s.downMu.Unlock()
		if err != nil {
			return
		}
	}
}

func (h *requestHandler) getBreaker(id string, open bool, remote net.Addr) *breakerSession {
	h.sessionMu.Lock()
	defer h.sessionMu.Unlock()
	if h.closing {
		return nil
	}
	if s := h.breakers[id]; s != nil || !open {
		return s
	}
	if h.breakers == nil {
		h.breakers = make(map[string]*breakerSession)
	}
	if len(h.breakers) >= 128 {
		return nil
	}
	peer, worker := net.Pipe()
	s := &breakerSession{worker: worker, changed: make(chan struct{}), done: make(chan struct{})}
	s.touch.Store(time.Now().UnixNano())
	h.breakers[id] = s
	go h.addConn(h.ctx, stat.Connection(&splitConn{reader: peer, writer: peer, remote: remote}))
	go s.produce()
	go func() {
		ticker := time.NewTicker(breakerIdle)
		defer ticker.Stop()
		for {
			select {
			case now := <-ticker.C:
				if now.Sub(time.Unix(0, s.touch.Load())) >= breakerIdleExpiry {
					h.closeBreaker(id, s)
					return
				}
			case <-s.done:
				return
			}
		}
	}()
	return s
}

func (h *requestHandler) closeBreaker(id string, s *breakerSession) {
	h.sessionMu.Lock()
	if h.breakers[id] != s {
		h.sessionMu.Unlock()
		return
	}
	delete(h.breakers, id)
	h.sessionMu.Unlock()
	s.stop()
}

func (h *requestHandler) stopBreakers() {
	h.sessionMu.Lock()
	h.closing = true
	sessions := h.breakers
	h.breakers = nil
	h.sessionMu.Unlock()
	for _, s := range sessions {
		s.stop()
	}
}

func (s *breakerSession) stop() {
	close(s.done)
	_ = s.worker.Close()
}

func (h *requestHandler) serveBreaker(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id, op := q.Get("hray16"), q.Get("op")
	if len(id) != 32 {
		http.NotFound(w, r)
		return
	}
	if _, err := hex.DecodeString(id); err != nil {
		http.NotFound(w, r)
		return
	}
	remote, _ := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	s := h.getBreaker(id, op == "open" && r.Method == http.MethodPost && r.ContentLength == 0, remote)
	if s == nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case op == "open" && r.Method == http.MethodPost && r.ContentLength == 0:
		w.WriteHeader(http.StatusNoContent)
	case op == "close" && r.Method == http.MethodPost && r.ContentLength == 0:
		h.closeBreaker(id, s)
		w.WriteHeader(http.StatusNoContent)
	case op == "up" && r.Method == http.MethodPost:
		s.serveUpload(w, r, q.Get("seq"))
	case op == "down" && r.Method == http.MethodGet:
		s.serveDownload(w, r, q)
	default:
		http.NotFound(w, r)
	}
}

func (s *breakerSession) serveUpload(w http.ResponseWriter, r *http.Request, seqText string) {
	seq, err := strconv.ParseUint(seqText, 10, 64)
	if err != nil || r.ContentLength < 1 || r.ContentLength > breakerMaxChunk {
		http.NotFound(w, r)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, breakerMaxChunk+1))
	if err != nil || int64(len(data)) != r.ContentLength {
		http.NotFound(w, r)
		return
	}
	s.upMu.Lock()
	defer s.upMu.Unlock()
	switch {
	case seq == s.nextUp:
		// Commit the accepted write once; retries of this sequence only acknowledge it.
		_ = s.worker.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err = s.worker.Write(data)
		_ = s.worker.SetWriteDeadline(time.Time{})
		if err != nil {
			_ = s.worker.Close()
			http.NotFound(w, r)
			return
		}
		s.nextUp++
	case s.nextUp == 0 || seq != s.nextUp-1:
		http.NotFound(w, r)
		return
	}
	s.touch.Store(time.Now().UnixNano())
	w.WriteHeader(http.StatusNoContent)
}

func (s *breakerSession) serveDownload(w http.ResponseWriter, r *http.Request, q url.Values) {
	seq, seqErr := strconv.ParseUint(q.Get("seq"), 10, 64)
	ack, ackErr := strconv.ParseUint(q.Get("ack"), 10, 64)
	if seqErr != nil || ackErr != nil || ack > seq || seq-ack >= breakerWindow {
		http.NotFound(w, r)
		return
	}
	s.downMu.Lock()
	if ack > s.nextDown || seq < s.ack {
		s.downMu.Unlock()
		http.NotFound(w, r)
		return
	}
	if ack > s.ack {
		for i := s.ack; i < ack; i++ {
			s.chunks[i%breakerWindow] = breakerChunk{}
		}
		s.ack = ack
		s.notify()
	}
	s.touch.Store(time.Now().UnixNano())
	wait := breakerIdle
	if q.Get("active") == "1" {
		wait = breakerBurst
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for seq >= s.nextDown && !s.eof {
		changed := s.changed
		s.downMu.Unlock()
		select {
		case <-changed:
		case <-timer.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-s.done:
			http.NotFound(w, r)
			return
		case <-r.Context().Done():
			return
		}
		s.downMu.Lock()
	}
	if seq < s.ack {
		s.downMu.Unlock()
		http.NotFound(w, r)
		return
	}
	chunk := breakerChunk{eof: true}
	if seq < s.nextDown {
		chunk = s.chunks[seq%breakerWindow]
	}
	s.downMu.Unlock()
	if chunk.eof {
		w.Header().Set("X-Chimera-EOF", "1")
	}
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(chunk.data)
}
