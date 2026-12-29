package chimera

import (
	"context"
	"sync"
	"time"

	chimerah2 "golang.org/x/net/http2/chimera"
)

const (
	trafficMaxChat = "max-chat"
	trafficMaxFeed = "max-feed"
	feedLanes      = 4
)

// Each lane is a lazy H2 connection pool. Share the verified TLS dialer
// (including its single ticket budget) but never copy an initialized Transport.
type streamPool struct {
	lanes  []*chimerah2.Transport
	mu     sync.Mutex
	active [feedLanes]int

	// One independent control socket per live profile/destination. It is
	// never eligible for stream reservations, even in the feed preset.
	companion bool
	retired   bool
	stop      context.CancelFunc
	expiry    *time.Timer
}

func newStreamPool(profile string, primary *chimerah2.Transport) *streamPool {
	p := &streamPool{lanes: []*chimerah2.Transport{primary}}
	if profile == trafficMaxChat || profile == trafficMaxFeed {
		primary.StrictMaxConcurrentStreams = true
		p.companion = true
	}
	if profile == trafficMaxFeed {
		for len(p.lanes) < feedLanes {
			p.lanes = append(p.lanes, &chimerah2.Transport{
				TLSClientConfig:            primary.TLSClientConfig,
				DialTLSContext:             primary.DialTLSContext,
				MaxHeaderListSize:          primary.MaxHeaderListSize,
				DisableCompression:         primary.DisableCompression,
				Route12:                    primary.Route12,
				StrictMaxConcurrentStreams: true,
				IdleConnTimeout:            5 * time.Second,
			})
		}
	}
	return p
}

// Count opening and established streams, including their pre-header retry.
// Prefer the primary on ties so a serial workload never opens extra sockets.
// The open timeout and splitConn.Close can race; release a reservation once.
func (p *streamPool) reserve(cancel context.CancelFunc) (*chimerah2.Transport, context.CancelFunc) {
	if !p.companion {
		return p.lanes[0], cancel
	}
	p.mu.Lock()
	if p.expiry != nil {
		p.expiry.Stop()
		p.expiry = nil
	}
	best := 0
	for i := 1; i < len(p.lanes); i++ {
		if p.active[i] < p.active[best] {
			best = i
		}
	}
	p.active[best]++
	p.mu.Unlock()
	return p.lanes[best], sync.OnceFunc(func() {
		cancel()
		p.mu.Lock()
		p.active[best]--
		if p.stop != nil && p.active == [feedLanes]int{} {
			// Only application streams renew the idle budget. A timer that
			// raced a new reservation must not cancel its successor.
			var timer *time.Timer
			timer = time.AfterFunc(p.lanes[0].IdleConnTimeout, func() {
				p.mu.Lock()
				defer p.mu.Unlock()
				if p.expiry == timer {
					p.stop()
					p.stop, p.expiry = nil, nil
				}
			})
			p.expiry = timer
		}
		p.mu.Unlock()
	})
}

// Start only after a successful authenticated HTTP/2 open, never for a
// probe, a failed dial or a breaker request. No stream waits on this dial.
func (p *streamPool) startCompanion(token string) {
	if !p.companion {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stop != nil || p.retired {
		return
	}
	ctx, stop := context.WithCancel(context.Background())
	p.stop = stop
	go runCompanion(ctx, p.lanes[0], token)
}

func (p *streamPool) retire() {
	p.mu.Lock()
	p.retired = true
	if p.expiry != nil {
		p.expiry.Stop()
		p.expiry = nil
	}
	if p.stop != nil {
		p.stop()
		p.stop = nil
	}
	p.mu.Unlock()
	for _, lane := range p.lanes {
		lane.Retire()
	}
}
