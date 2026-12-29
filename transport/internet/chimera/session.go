package chimera

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/transport/internet"
)

var errRoute12NoSession = errors.New("chimera: route12 requires a usable TLS 1.2 ticket")

// VLESS retries failed dials. Replaying a failed bootstrap or an exhausted
// refresh would repeat the full certificate flight on the bootstrap port.
// Plain TCP dial failures retain the normal outbound retry policy.
func stopResumeRetry(err error) error {
	return fmt.Errorf("%w: %w", retry.ErrNoRetry, err)
}

// Each pool belongs to one immutable profile and direct destination. In
// resume-only mode uTLS sees a private staging cache for each handshake:
// neither a late failure nor a rejected full handshake can overwrite a
// newer ticket. Never store session secrets in a subscription or on disk.
type clientSessions struct {
	standard utls.ClientSessionCache
	mu       sync.Mutex
	current  *routeTicket
	fetch    *ticketFetch
}

type routeTicket struct {
	state  *utls.ClientSessionState
	issued time.Time
	uses   uint32
}

func (t *routeTicket) expired(r *Route12) bool {
	return r.TicketMaxAgeSeconds != 0 && time.Since(t.issued) >= time.Duration(r.TicketMaxAgeSeconds)*time.Second
}

type ticketFetch struct {
	done chan struct{}
	err  error
}

func newClientSessions(r *Route12, enabled bool) *clientSessions {
	s := new(clientSessions)
	if enabled && r.GetDirect() != route12DirectResumeOnly {
		s.standard = utls.NewLRUClientSessionCache(8)
	}
	return s
}

func bootstrapTicket(ctx context.Context, dest xnet.Destination, dial func(context.Context, xnet.Destination) (net.Conn, error),
	config *tls.Config, plan route12Plan) (*routeTicket, error) {
	// A full, unsigned TLS handshake with the same identity and ALPN.
	// No HTTP preface, Bearer, UUID or application bytes go to this port.
	plan.direct = route12DirectFullResume
	raw, err := dial(ctx, dest)
	if err != nil {
		return nil, err
	}
	stage := utls.NewLRUClientSessionCache(1)
	conn, err := route12Handshake(ctx, raw, config, &plan, stage, true)
	if err != nil {
		return nil, stopResumeRetry(err)
	}
	defer conn.Close()
	state, ok := stage.Get(plan.sni)
	if !ok || state.Vers() != utls.VersionTLS12 || !state.EMS() || len(state.SessionTicket()) == 0 {
		return nil, stopResumeRetry(errRoute12NoSession)
	}
	return &routeTicket{state: state, issued: time.Now()}, nil
}

// Reserve before building the Hello. Even a failed dial consumes a use;
// concurrent breaker requests must not overspend a ticket. Never hold the
// lock over network I/O, and allow waiters to cancel independently.
func (s *clientSessions) reserve(ctx context.Context, r *Route12, fetch func() (*routeTicket, error)) (*routeTicket, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if r.TicketMaxUses == 1 {
			// A one-use ticket cannot serve a waiter. Let concurrent
			// connections fetch independently, without publishing it.
			return fetch()
		}
		s.mu.Lock()
		if t := s.current; t != nil && (r.TicketMaxUses == 0 || t.uses < r.TicketMaxUses) && !t.expired(r) {
			t.uses++
			s.mu.Unlock()
			return t, nil
		}
		if f := s.fetch; f != nil {
			s.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-f.done:
				if f.err != nil && !errors.Is(f.err, context.Canceled) && !errors.Is(f.err, context.DeadlineExceeded) {
					return nil, f.err
				}
				continue
			}
		}
		f := &ticketFetch{done: make(chan struct{})}
		s.current, s.fetch = nil, f
		s.mu.Unlock()
		t, err := fetch()
		s.mu.Lock()
		if err == nil {
			t.uses = 1
			s.current = t
		}
		s.fetch, f.err = nil, err
		close(f.done)
		s.mu.Unlock()
		return t, err
	}
}

func (s *clientSessions) replace(old, next *routeTicket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == old {
		s.current = next
	}
}

func (s *clientSessions) dialResumed(ctx context.Context, dest xnet.Destination, stream *internet.MemoryStreamConfig,
	config *tls.Config, r *Route12) (net.Conn, error) {
	return s.dialResumedWith(ctx, dest, config, r, func(ctx context.Context, dest xnet.Destination) (net.Conn, error) {
		return dialTCP(ctx, dest, stream)
	})
}

func (s *clientSessions) dialResumedWith(ctx context.Context, dest xnet.Destination, config *tls.Config, r *Route12,
	dial func(context.Context, xnet.Destination) (net.Conn, error)) (net.Conn, error) {
	if config.SessionTicketsDisabled || r.BootstrapPort == uint32(dest.Port) {
		return nil, errors.New("chimera: resume-only needs tickets and a distinct bootstrap port")
	}
	plan, err := parseRoute12Plan(r, config.ServerName)
	if err != nil {
		return nil, err
	}
	boot := dest
	boot.Port = xnet.Port(r.BootstrapPort)
	fetch := func() (*routeTicket, error) {
		return bootstrapTicket(ctx, boot, dial, config, *plan)
	}
	for attempt := 0; ; attempt++ {
		t, err := s.reserve(ctx, r, fetch)
		if err != nil {
			return nil, err
		}
		raw, err := dial(ctx, dest)
		if err != nil {
			return nil, err
		}
		// DNS and TCP establishment can outlive a reservation. Do not
		// send a stale ticket; share the same single refresh budget as EOF.
		if t.expired(r) {
			raw.Close()
			s.replace(t, nil)
			if attempt != 0 {
				return nil, stopResumeRetry(errRoute12NoSession)
			}
			continue
		}
		stage := utls.NewLRUClientSessionCache(1)
		stage.Put(plan.sni, t.state)
		conn, err := route12Handshake(ctx, raw, config, plan, stage, false)
		if err == nil {
			// RFC 5077 permits a replacement ticket on resumption.
			if next, ok := stage.Get(plan.sni); ok && len(next.SessionTicket()) != 0 &&
				!bytes.Equal(next.SessionTicket(), t.state.SessionTicket()) {
				s.replace(t, &routeTicket{state: next, issued: time.Now()})
			}
			return conn, nil
		}
		// The resume-only dispatcher closes without a first flight on
		// ticket-key rotation. Refresh once, before HTTP, never on a TLS
		// authentication error or a request cancellation.
		if ctx.Err() != nil || !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, errRoute12NoSession)) {
			return nil, stopResumeRetry(err)
		}
		s.replace(t, nil)
		if attempt != 0 {
			return nil, stopResumeRetry(err)
		}
	}
}
