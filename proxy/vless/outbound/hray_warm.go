package outbound

import (
	"context"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const (
	// A burst of app connections can consume several sockets at once. Three
	// sockets cover the first Telegram burst without blocking the foreground.
	hrayWarmCount = 3
	// Dial budget for each background socket.
	hrayWarmTimeout = 3 * time.Second
	// Must outlive the usual gap between VPN connect and the first Telegram
	// flow. The server drops an un-requested connection after ~60 s.
	hrayWarmTTL = 20 * time.Second
	// With refill enabled, consumed sockets are replaced only during this
	// window, so the cost stays bounded to the app-start burst.
	hrayWarmWindow = 60 * time.Second
)

func hrayWarmRefillEnabled() bool {
	return platform.NewEnvFlag("hray.warm.refill").GetValue(func() string { return "" }) == "true"
}

// A small pool of single-use, short-lived transport connections. It never
// sends a VLESS request in advance or waits on the foreground path.
type hrayWarmPool struct {
	mu        sync.Mutex
	closed    bool
	refill    bool
	windowEnd time.Time
	nextMiss  time.Time
	dial      func(context.Context) (stat.Connection, error)
	dialing   int
	conns     []stat.Connection
	expires   []time.Time
	timers    []*time.Timer
}

func (h *Handler) StartHrayWarm() {
	if h.closeReverse != nil || h.testpre != 0 || h.encryption != nil {
		return
	}
	h.hrayWarm.start(func(ctx context.Context) (stat.Connection, error) {
		ob := &session.Outbound{Target: h.server.Destination}
		h.parent.SetOutboundGateway(ctx, ob)
		return h.parent.Transport.Dial(session.ContextWithOutbounds(ctx, []*session.Outbound{ob}), h.server.Destination)
	}, hrayWarmRefillEnabled())
}

func (p *hrayWarmPool) start(dial func(context.Context) (stat.Connection, error), refill bool) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.refill = refill
	p.dial = dial
	p.windowEnd = time.Now().Add(hrayWarmWindow)
	p.mu.Unlock()
	for range hrayWarmCount {
		go p.dialOne()
	}
}

func (p *hrayWarmPool) dialOne() {
	p.mu.Lock()
	if p.closed || len(p.conns)+p.dialing >= hrayWarmCount {
		p.mu.Unlock()
		return
	}
	dial := p.dial
	p.dialing++
	p.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), hrayWarmTimeout)
	defer cancel()
	conn, err := dial(ctx)

	p.mu.Lock()
	defer p.mu.Unlock()
	p.dialing--
	if p.closed || ctx.Err() != nil || err != nil || conn == nil {
		if conn != nil {
			conn.Close()
		}
		errors.LogDebug(context.Background(), "hray.warm.unavailable")
		return
	}
	expires := time.Now().Add(hrayWarmTTL)
	var timer *time.Timer
	timer = time.AfterFunc(hrayWarmTTL, func() { p.expire(conn) })
	p.conns = append(p.conns, conn)
	p.expires = append(p.expires, expires)
	p.timers = append(p.timers, timer)
	errors.LogDebug(context.Background(), "hray.warm.ready")
}

func (p *hrayWarmPool) expire(conn stat.Connection) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, c := range p.conns {
		if c == conn {
			p.removeLocked(i)
			conn.Close()
			return
		}
	}
}

func (p *hrayWarmPool) removeLocked(i int) {
	if p.timers[i] != nil {
		p.timers[i].Stop()
	}
	p.conns = append(p.conns[:i], p.conns[i+1:]...)
	p.expires = append(p.expires[:i], p.expires[i+1:]...)
	p.timers = append(p.timers[:i], p.timers[i+1:]...)
}

func (p *hrayWarmPool) take() stat.Connection {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for i := range p.conns {
		if !now.Before(p.expires[i]) {
			continue
		}
		conn := p.conns[i]
		p.removeLocked(i)
		if p.refill && now.Before(p.windowEnd) && p.dial != nil {
			errors.LogDebug(context.Background(), "hray.warm.refill")
			go p.dialOne()
		}
		return conn
	}
	// Recover on demand after all startup dials failed or all sockets expired.
	// One attempt per dial budget avoids a background storm during an outage.
	if p.refill && !p.closed && p.dial != nil && p.dialing == 0 &&
		now.Before(p.windowEnd) && !now.Before(p.nextMiss) {
		p.nextMiss = now.Add(hrayWarmTimeout)
		errors.LogDebug(context.Background(), "hray.warm.refill")
		go p.dialOne()
	}
	return nil
}

func (p *hrayWarmPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, timer := range p.timers {
		if timer != nil {
			timer.Stop()
		}
	}
	for _, conn := range p.conns {
		conn.Close()
	}
	p.conns = nil
	p.expires = nil
	p.timers = nil
}
