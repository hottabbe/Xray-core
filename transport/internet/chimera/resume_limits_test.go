package chimera

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

func TestHrayBreakerResumeDialFailure(t *testing.T) {
	for _, direct := range []string{route12DirectFullResume, route12DirectResumeOnly} {
		calls := 0
		b := breakerClient{
			cfg: &Config{Route12: &Route12{Direct: direct}},
			dial: func(context.Context) (net.Conn, error) {
				calls++
				return nil, io.ErrUnexpectedEOF
			},
		}
		_, err := b.open(t.Context())
		want := 3
		if direct == route12DirectResumeOnly {
			want = 1
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) || calls != want {
			t.Fatalf("%s: calls=%d, err=%v", direct, calls, err)
		}
	}
}

func TestHrayTicketExpiresDuringDial(t *testing.T) {
	cert, roots, pin := route12TestCertificate(t)
	server := &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}
	r := &Route12{Version: 1, Direct: route12DirectResumeOnly, Sni: "entry.test", BootstrapPort: 8443,
		TicketMaxAgeSeconds: 30, Key: strings.Repeat("12", 32), SpkiSha256: []string{pin}}
	cfg := &tls.Config{ServerName: r.Sni, RootCAs: roots}
	pool := newClientSessions(r, true)
	var boots, directs int
	observed := make(chan int, 2)
	dial := func(_ context.Context, d xnet.Destination) (net.Conn, error) {
		c, peer := net.Pipe()
		peer.SetDeadline(time.Now().Add(2 * time.Second))
		if d.Port == 8443 {
			boots++
			go func() {
				defer peer.Close()
				s := tls.Server(peer, server)
				if s.Handshake() == nil {
					_, _ = io.Copy(io.Discard, s)
				}
			}()
		} else {
			directs++
			// A real ticket was reserved. Advance its age while TCP
			// establishment is still in progress, before the first write.
			pool.current.issued = time.Now().Add(-time.Minute)
			go func() {
				defer peer.Close()
				var b [1]byte
				n, _ := peer.Read(b[:])
				observed <- n
			}()
		}
		return c, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dest := xnet.TCPDestination(xnet.LocalHostIP, 443)
	_, err := pool.dialResumedWith(ctx, dest, cfg, r, dial)
	if boots != 2 || directs != 2 || !errors.Is(err, errRoute12NoSession) || pool.current != nil {
		t.Fatalf("bootstrap=%d direct=%d error=%v", boots, directs, err)
	}
	for range directs {
		if <-observed != 0 {
			t.Fatal("sent stale ClientHello")
		}
	}
}
