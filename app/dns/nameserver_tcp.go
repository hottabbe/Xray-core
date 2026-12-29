package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net/url"
	"sync/atomic"
	"time"

	dns_feature "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/protocol/dns"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport/internet"
)

// TCPNameServer implemented DNS over TCP (RFC7766).
type TCPNameServer struct {
	cacheController *CacheController
	destination     *net.Destination
	reqID           uint32
	dial            func(context.Context) (net.Conn, error)
	pool            *hrayDNSConnPool
	clientIP        net.IP
}

// Close implements common.Closable.
func (s *TCPNameServer) Close() error {
	if s.pool != nil {
		s.pool.Close()
	}
	return s.cacheController.Close()
}

// NewTCPNameServer creates DNS over TCP server object for remote resolving.
func NewTCPNameServer(
	url *url.URL,
	dispatcher routing.Dispatcher,
	disableCache bool, serveStale bool, serveExpiredTTL uint32,
	clientIP net.IP,
) (*TCPNameServer, error) {
	s, err := baseTCPNameServer(url, "TCP", disableCache, serveStale, serveExpiredTTL, clientIP)
	if err != nil {
		return nil, err
	}

	s.dial = func(ctx context.Context) (net.Conn, error) {
		link, err := dispatcher.Dispatch(toDnsContext(ctx, s.destination.String()), *s.destination)
		if err != nil {
			return nil, err
		}

		return cnc.NewConnection(
			cnc.ConnectionInputMulti(link.Writer),
			cnc.ConnectionOutputMulti(link.Reader),
		), nil
	}
	s.pool = newHrayDNSConnPool(4, 30*time.Second, s.dial)

	errors.LogInfo(context.Background(), "DNS: created TCP client initialized for ", url.String())
	return s, nil
}

// NewTCPLocalNameServer creates DNS over TCP client object for local resolving
func NewTCPLocalNameServer(url *url.URL, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*TCPNameServer, error) {
	s, err := baseTCPNameServer(url, "TCPL", disableCache, serveStale, serveExpiredTTL, clientIP)
	if err != nil {
		return nil, err
	}

	s.dial = func(ctx context.Context) (net.Conn, error) {
		return internet.DialSystem(ctx, *s.destination, nil)
	}
	s.pool = newHrayDNSConnPool(4, 30*time.Second, s.dial)

	errors.LogInfo(context.Background(), "DNS: created Local TCP client initialized for ", url.String())
	return s, nil
}

func baseTCPNameServer(url *url.URL, prefix string, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*TCPNameServer, error) {
	port := net.Port(53)
	if url.Port() != "" {
		var err error
		if port, err = net.PortFromString(url.Port()); err != nil {
			return nil, err
		}
	}
	dest := net.TCPDestination(net.ParseAddress(url.Hostname()), port)

	s := &TCPNameServer{
		cacheController: NewCacheController(prefix+"//"+dest.NetAddr(), disableCache, serveStale, serveExpiredTTL),
		destination:     &dest,
		clientIP:        clientIP,
	}

	return s, nil
}

// Name implements Server.
func (s *TCPNameServer) Name() string {
	return s.cacheController.name
}

// IsDisableCache implements Server.
func (s *TCPNameServer) IsDisableCache() bool {
	return s.cacheController.disableCache
}

func (s *TCPNameServer) newReqID() uint16 {
	return uint16(atomic.AddUint32(&s.reqID, 1))
}

// getCacheController implements CachedNameserver.
func (s *TCPNameServer) getCacheController() *CacheController {
	return s.cacheController
}

// sendQuery implements CachedNameserver.
func (s *TCPNameServer) sendQuery(ctx context.Context, noResponseErrCh chan<- error, fqdn string, option dns_feature.IPOption) {
	errors.LogInfo(ctx, s.Name(), " querying DNS for: ", fqdn)

	reqs, err := buildReqMsgs(fqdn, option, s.newReqID, genEDNS0Options(s.clientIP, 0))
	if err != nil {
		errors.LogErrorInner(ctx, err, "failed to build dns query for ", fqdn)
		if noResponseErrCh != nil {
			select {
			case noResponseErrCh <- err:
			default:
			}
		}
		return
	}

	var deadline time.Time
	if d, ok := ctx.Deadline(); ok {
		deadline = d
	} else {
		deadline = time.Now().Add(time.Second * 5)
	}

	for _, req := range reqs {
		go func(r *dnsRequest) {
			report := func(err error) {
				errors.LogErrorInner(ctx, err, "failed to query DNS over TCP")
				if noResponseErrCh != nil {
					select {
					case noResponseErrCh <- err:
					default:
					}
				}
			}
			dnsCtx := ctx
			if inbound := session.InboundFromContext(ctx); inbound != nil {
				dnsCtx = session.ContextWithInbound(dnsCtx, inbound)
			}
			dnsCtx = session.ContextWithContent(dnsCtx, &session.Content{
				Protocol:       "dns",
				SkipDNSResolve: true,
			})
			var cancel context.CancelFunc
			dnsCtx, cancel = context.WithDeadline(dnsCtx, deadline)
			defer cancel()

			packed, err := dns.PackMessage(r.msg)
			if err != nil {
				report(err)
				return
			}
			length := int(packed.Len())
			wire := make([]byte, 2+length)
			binary.BigEndian.PutUint16(wire, uint16(length))
			copy(wire[2:], packed.Bytes())
			packed.Release()

			var response []byte
			for attempt := 0; attempt < 2; attempt++ {
				conn, reused, acquireErr := s.pool.acquire(dnsCtx)
				if acquireErr != nil {
					report(acquireErr)
					return
				}
				cancelIO := context.AfterFunc(dnsCtx, func() {
					_ = conn.SetDeadline(time.Now())
				})
				err = conn.SetDeadline(deadline)
				if err == nil {
					if _, err = conn.Write(wire); err == nil {
						var header [2]byte
						if _, err = io.ReadFull(conn, header[:]); err == nil {
							size := int(binary.BigEndian.Uint16(header[:]))
							if size == 0 {
								err = errors.New("empty DNS over TCP response")
							} else {
								response = make([]byte, size)
								_, err = io.ReadFull(conn, response)
							}
						}
					}
				}
				if !cancelIO() {
					_ = conn.Close()
					if dnsCtx.Err() != nil {
						err = dnsCtx.Err()
					}
					report(err)
					return
				}
				if err != nil {
					_ = conn.Close()
					if reused && attempt == 0 && dnsCtx.Err() == nil {
						continue
					}
					report(err)
					return
				}
				if err = conn.SetDeadline(time.Time{}); err != nil {
					_ = conn.Close()
					report(err)
					return
				}
				s.pool.release(conn)
				break
			}

			rec, err := parseResponse(response)
			if err != nil {
				report(err)
				return
			}
			s.cacheController.updateRecord(r, rec)
		}(req)
	}
}

// QueryIP implements Server.
func (s *TCPNameServer) QueryIP(ctx context.Context, domain string, option dns_feature.IPOption) ([]net.IP, uint32, error) {
	return queryIP(ctx, s, domain, option)
}
