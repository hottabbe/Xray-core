package chimera

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestHrayTrafficConnections(t *testing.T) {
	for _, tt := range []struct {
		profile string
		want    int
	}{{"", 1}, {"standard", 1}, {"max-chat", 1}, {"max-feed", 4}} {
		t.Run(tt.profile, func(t *testing.T) {
			dest, settings := testH2Relay(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(200)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			})
			defer runtime.KeepAlive(settings)
			settings.ProtocolSettings.(*Config).TrafficProfile = tt.profile
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var streams []net.Conn
			sockets := map[string]int{}
			for range 8 {
				c, err := Dial(ctx, dest, settings)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				streams = append(streams, c)
				sockets[c.LocalAddr().String()]++
			}
			if len(sockets) != tt.want {
				t.Fatalf("concurrent streams used %v, want %d sockets", sockets, tt.want)
			}
			for _, count := range sockets {
				if count != 8/tt.want {
					t.Fatalf("imbalanced streams: %v", sockets)
				}
			}
			for _, c := range streams {
				c.Close()
			}
			next, err := Dial(ctx, dest, settings)
			if err != nil {
				t.Fatal(err)
			}
			defer next.Close()
			if next.LocalAddr().String() != streams[0].LocalAddr().String() {
				t.Fatal("serial workload did not reuse primary")
			}
		})
	}
}

func TestHrayTrafficConcurrentOpen(t *testing.T) {
	reached := make(chan string, 16)
	dest, settings := testH2Relay(t, func(w http.ResponseWriter, r *http.Request) {
		reached <- r.RemoteAddr
		<-r.Context().Done()
	})
	defer runtime.KeepAlive(settings)
	settings.ProtocolSettings.(*Config).TrafficProfile = trafficMaxFeed
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range cap(reached) {
		wg.Go(func() {
			c, err := Dial(ctx, dest, settings)
			if err == nil {
				c.Close()
				t.Error("unexpected response")
			}
		})
	}
	peers := make(map[string]int)
	for range cap(reached) {
		select {
		case addr := <-reached:
			peers[addr]++
		case <-ctx.Done():
			t.Fatalf("concurrent opens stalled: %v", peers)
		}
	}
	cancel()
	wg.Wait()
	for _, count := range peers {
		if count != cap(reached)/feedLanes {
			t.Fatalf("unbalanced reservations: %v", peers)
		}
	}
	tc, err := strictTLSConfig(settings)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := getTransport(dest, settings.ProtocolSettings.(*Config), settings, tc, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if pool.active != [feedLanes]int{} {
		t.Fatalf("leaked or double-released reservations: %v", pool.active)
	}
}

func tunnelTestSettings(server bool, cert, key []byte) *internet.MemoryStreamConfig {
	s := transportSettings(server, "fixture", cert, key)
	tc := s.SecuritySettings.(*xraytls.Config)
	tc.Fingerprint, tc.NextProtocol, tc.MinVersion, tc.MaxVersion = "", nil, "1.3", "1.3"
	cfg := s.ProtocolSettings.(*Config)
	if server {
		cfg.Tls13Tunnel = true
	} else {
		cfg.TrafficProfile = trafficMaxFeed
		cfg.Route12 = &Route12{Version: 1, Sni: "localhost", Key: strings.Repeat("07", 32), Direct: RouteTLS13Full}
	}
	return s
}

func TestHrayTLS13Tunnel(t *testing.T) {
	cert, key := testCertificate(t)
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(freeTCPPort(t)))
	l, err := Listen(t.Context(), xnet.LocalHostIP, dest.Port, tunnelTestSettings(true, cert, key),
		func(_ context.Context, c stat.Connection) {
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	for _, offered := range [][]string{{"h2"}, {"http/1.1"}} {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", l.Addr().String(), &tls.Config{
			RootCAs: roots, ServerName: "localhost", NextProtos: offered, MinVersion: tls.VersionTLS13,
		})
		if err == nil {
			c.Close()
			t.Fatalf("dedicated listener accepted ALPN %v", offered)
		}
	}
	for _, mode := range []string{"stream-one", breakerMode} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			s := tunnelTestSettings(false, cert, nil)
			s.ProtocolSettings.(*Config).Mode = mode
			c, err := Dial(ctx, dest, s)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			want := bytes.Repeat([]byte("tunnel"), 8192)
			write := make(chan error, 1)
			go func() { _, err := c.Write(want); write <- err }()
			got := make([]byte, len(want))
			if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("round trip: %v", err)
			}
			if err := <-write; err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, bad := range []string{"pin", "name", "alpn", "resumption", "version", "token"} {
		t.Run("reject-"+bad, func(t *testing.T) {
			s := tunnelTestSettings(false, cert, nil)
			cfg := s.ProtocolSettings.(*Config)
			tc := s.SecuritySettings.(*xraytls.Config)
			switch bad {
			case "pin":
				cfg.Route12.SpkiSha256 = []string{strings.Repeat("01", 32)}
			case "name":
				cfg.Route12.Sni = "other.test"
			case "alpn":
				tc.NextProtocol = []string{"h2"}
			case "resumption":
				tc.EnableSessionResumption = true
			case "version":
				tc.MinVersion = "1.2"
			case "token":
				cfg.Token = "wrong"
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			if c, err := Dial(ctx, dest, s); err == nil {
				c.Close()
				t.Fatal("unexpected success")
			} else if ctx.Err() != nil {
				t.Fatal("open hung until timeout")
			}
		})
	}
}

func TestHrayTLS13GuestGetsNoRequest(t *testing.T) {
	cert, key := testCertificate(t)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	guest, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	defer guest.Close()
	observed := make(chan error, 1)
	go func() {
		c, err := guest.Accept()
		if err == nil {
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = io.WriteString(c, "other-protocol"); err == nil {
				n, e := c.Read(make([]byte, 1024))
				if n != 0 || !isClosedRead(e) {
					err = io.ErrUnexpectedEOF
				}
			}
		}
		observed <- err
	}()
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(guest.Addr().(*net.TCPAddr).Port))
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if c, err := Dial(ctx, dest, tunnelTestSettings(false, cert, nil)); err == nil {
		c.Close()
		t.Fatal("guest accepted as tunnel")
	}
	select {
	case err := <-observed:
		if err != nil {
			t.Fatalf("guest: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func isClosedRead(err error) bool {
	if e, ok := err.(net.Error); ok && e.Timeout() {
		return false
	}
	return err != nil
}
