package chimera

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	utls "github.com/refraction-networking/utls"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/transport/internet"
)

func TestHrayResumeOnly(t *testing.T) {
	cert, roots, pin := route12TestCertificate(t)
	for _, mode := range []string{"browser", "no-1.3-offer", "bad-pin", "no-issuance", "full-direct", "other-key", "rotate", "reject-twice", "wrong-alpn", "tls13-only", "parallel"} {
		t.Run(mode, func(t *testing.T) {
			cfg := &tls.Config{
				MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, NextProtos: []string{"h2"},
				Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: mode == "no-issuance",
			}
			if mode == "wrong-alpn" {
				cfg.NextProtos = []string{"http/1.1"}
			}
			if mode == "tls13-only" {
				cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
			}
			var bootCount, directCount, resumed, unexpected atomic.Int32
			var wg sync.WaitGroup
			listen := func(bootstrap bool) xnet.Port {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { ln.Close() })
				wg.Go(func() {
					for {
						raw, err := ln.Accept()
						if err != nil {
							return
						}
						raw.SetDeadline(time.Now().Add(3 * time.Second))
						server := cfg
						if bootstrap {
							bootCount.Add(1)
						} else {
							attempt := directCount.Add(1)
							if mode == "reject-twice" || mode == "rotate" && attempt == 2 {
								// Like the dispatcher on rejection: read the Hello,
								// then close before any bytes of the server flight.
								var hdr [5]byte
								if _, err := io.ReadFull(raw, hdr[:]); err == nil {
									io.CopyN(io.Discard, raw, int64(hdr[3])<<8+int64(hdr[4]))
								}
								raw.Close()
								continue
							}
							if mode == "other-key" {
								server = cfg.Clone()
								var key [32]byte
								rand.Read(key[:])
								server.SetSessionTicketKeys([][32]byte{key})
							} else if mode == "full-direct" {
								server = cfg.Clone()
								server.SessionTicketsDisabled = true
							}
						}
						c := tls.Server(raw, server)
						if err := c.Handshake(); err == nil {
							state := c.ConnectionState()
							if state.ServerName != "entry.test" || state.DidResume == bootstrap {
								unexpected.Add(1)
							}
							if state.DidResume {
								resumed.Add(1)
							}
							var b [1]byte
							if n, _ := c.Read(b[:]); n != 0 {
								unexpected.Add(1)
							}
						}
						c.Close()
					}
				})
				return xnet.Port(ln.Addr().(*net.TCPAddr).Port)
			}
			t.Cleanup(func() {
				wg.Wait()
				if unexpected.Load() != 0 {
					t.Error("unexpected identity, handshake type or application data")
				}
				if (mode == "browser" || mode == "no-1.3-offer" || mode == "rotate") && resumed.Load() != 2 {
					t.Errorf("server confirmed %d resumptions", resumed.Load())
				}
				if mode == "parallel" && resumed.Load() != 12 {
					t.Errorf("server confirmed %d resumptions", resumed.Load())
				}
			})
			r := &Route12{Version: 1, Direct: route12DirectResumeOnly, Sni: "entry.test", BootstrapPort: uint32(listen(true)),
				Key: strings.Repeat("12", 32), SpkiSha256: []string{pin}}
			if mode == "no-1.3-offer" {
				r.Offer = mode
			}
			if mode == "bad-pin" {
				r.SpkiSha256 = []string{strings.Repeat("00", 32)}
			}
			dest := xnet.TCPDestination(xnet.LocalHostIP, listen(false))
			client := &tls.Config{ServerName: "entry.test", RootCAs: roots}
			pool := newClientSessions(r, true)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			connect := func(ctx context.Context) (net.Conn, error) {
				return pool.dialResumed(ctx, dest, &internet.MemoryStreamConfig{}, client, r)
			}
			dial := func() error {
				c, err := connect(ctx)
				if err != nil {
					if c != nil {
						t.Error("returned an unauthenticated connection")
					}
					return err
				}
				defer c.Close()
				if !c.(*utls.UConn).ConnectionState().DidResume {
					return errors.New("direct full handshake")
				}
				return nil
			}
			if mode == "parallel" {
				r.TicketMaxUses = 3
				done := make(chan error, 12)
				for range cap(done) {
					go func() { done <- dial() }()
				}
				for range cap(done) {
					if err := <-done; err != nil {
						t.Error(err)
					}
				}
				if directCount.Load() != 12 || bootCount.Load() != 4 {
					t.Fatalf("got %d direct, %d bootstrap", directCount.Load(), bootCount.Load())
				}
				return
			}
			// Exercise the outer VLESS retry loop too. A rejected bootstrap
			// must not generate five new full certificate flights.
			err := retry.ExponentialBackoff(5, 0).On(func() error {
				if mode == "bad-pin" || mode == "reject-twice" {
					b := breakerClient{cfg: &Config{Route12: r}, dial: connect}
					_, err := b.open(ctx)
					return err
				}
				return dial()
			})
			switch mode {
			case "bad-pin", "no-issuance", "wrong-alpn", "tls13-only":
				if err == nil || bootCount.Load() != 1 || directCount.Load() != 0 || pool.current != nil {
					t.Fatalf("allowed direct connection without verified ticket: %v", err)
				}
			case "full-direct", "other-key":
				if err == nil || !strings.Contains(err.Error(), "not resumed") || directCount.Load() != 1 {
					t.Fatalf("accepted or retried a full direct handshake: %v", err)
				}
			case "reject-twice":
				if err == nil || bootCount.Load() != 2 || directCount.Load() != 2 || pool.current != nil {
					t.Fatalf("unbounded retry or stale ticket: %v", err)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				if err = dial(); err != nil {
					t.Fatal(err)
				}
				want := int32(1)
				if mode == "rotate" {
					want++
				}
				if directCount.Load() != want+1 || bootCount.Load() != want {
					t.Fatalf("got %d direct, %d bootstrap", directCount.Load(), bootCount.Load())
				}
			}
		})
	}
}

func TestHrayTicketReservations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pool := new(clientSessions)
		r := &Route12{TicketMaxUses: 3, TicketMaxAgeSeconds: 30}
		start := make(chan struct{})
		var issued atomic.Int32
		fetch := func() (*routeTicket, error) {
			issued.Add(1)
			<-start
			return &routeTicket{issued: time.Now()}, nil
		}
		got := make(chan *routeTicket, 12)
		for range cap(got) {
			go func() {
				tk, err := pool.reserve(t.Context(), r, fetch)
				if err != nil {
					t.Error(err)
				}
				got <- tk
			}()
		}
		synctest.Wait()
		if issued.Load() != 1 {
			t.Fatal("concurrent cold bootstrap")
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { _, err := pool.reserve(ctx, r, fetch); done <- err }()
		synctest.Wait()
		cancel()
		if !errors.Is(<-done, context.Canceled) {
			t.Fatal("waiter did not cancel independently")
		}
		close(start)
		count := make(map[*routeTicket]int)
		for range cap(got) {
			count[<-got]++
		}
		if len(count) != 4 || issued.Load() != 4 {
			t.Fatal("unexpected ticket issuance")
		}
		for ticket, n := range count {
			if ticket == nil || n != 3 {
				t.Fatal("ticket use budget violated")
			}
		}
		old, _ := pool.reserve(t.Context(), r, fetch)
		time.Sleep(30 * time.Second)
		next, _ := pool.reserve(t.Context(), r, fetch)
		pool.replace(old, nil)
		last, _ := pool.reserve(t.Context(), r, fetch)
		if old == next || next != last {
			t.Fatal("expired ticket or late failure replaced current ticket")
		}
	})
}
