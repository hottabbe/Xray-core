package dns

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// hrayDNSConnPool keeps a few idle TCP connections to the configured DNS
// upstream. Plain VLESS previously opened a new stream and outer connection
// for every A/AAAA lookup; reusing the stream for bursts avoids repeated TLS
// handshakes while the short idle deadline releases the radio afterwards.
type hrayDNSIdleConn struct {
	conn  net.Conn
	timer *time.Timer
}

type hrayDNSConnPool struct {
	dial    func(context.Context) (net.Conn, error)
	maxIdle int
	idleTTL time.Duration

	mu     sync.Mutex
	closed bool
	idle   []*hrayDNSIdleConn
}

var errHrayDNSPoolClosed = errors.New("dns tcp connection pool closed")

func newHrayDNSConnPool(maxIdle int, idleTTL time.Duration, dial func(context.Context) (net.Conn, error)) *hrayDNSConnPool {
	return &hrayDNSConnPool{dial: dial, maxIdle: maxIdle, idleTTL: idleTTL}
}

// acquire returns a pooled connection when available. The boolean reports
// that the connection was reused and may be stale after an idle period.
func (p *hrayDNSConnPool) acquire(ctx context.Context) (net.Conn, bool, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, false, errHrayDNSPoolClosed
	}
	if n := len(p.idle); n > 0 {
		item := p.idle[n-1]
		p.idle = p.idle[:n-1]
		if item.timer != nil {
			item.timer.Stop()
		}
		p.mu.Unlock()
		return item.conn, true, nil
	}
	p.mu.Unlock()
	conn, err := p.dial(ctx)
	if err != nil {
		return nil, false, err
	}
	return conn, false, nil
}

func (p *hrayDNSConnPool) release(conn net.Conn) {
	p.mu.Lock()
	if p.closed || len(p.idle) >= p.maxIdle {
		p.mu.Unlock()
		_ = conn.Close()
		return
	}
	item := &hrayDNSIdleConn{conn: conn}
	p.idle = append(p.idle, item)
	item.timer = time.AfterFunc(p.idleTTL, func() { p.expire(item) })
	p.mu.Unlock()
}

func (p *hrayDNSConnPool) expire(item *hrayDNSIdleConn) {
	p.mu.Lock()
	for i, candidate := range p.idle {
		if candidate == item {
			p.idle = append(p.idle[:i], p.idle[i+1:]...)
			p.mu.Unlock()
			_ = item.conn.Close()
			return
		}
	}
	p.mu.Unlock()
}

func (p *hrayDNSConnPool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, item := range idle {
		if item.timer != nil {
			item.timer.Stop()
		}
		_ = item.conn.Close()
	}
}
