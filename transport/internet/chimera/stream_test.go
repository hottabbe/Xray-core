package chimera

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

func testH2Relay(t *testing.T, handler http.HandlerFunc) (xnet.Destination, *internet.MemoryStreamConfig) {
	t.Helper()
	cert, key := testCertificate(t)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(handler)
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{pair},
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(s.Listener.Addr().(*net.TCPAddr).Port))
	return dest, transportSettings(false, "", cert, key)
}

func TestHrayStreamRejectDoesNotDrain(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			release := make(chan struct{})
			dest, cfg := testH2Relay(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/elsewhere")
				w.WriteHeader(status)
				_, _ = w.Write([]byte("x"))
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-r.Context().Done():
				}
			})
			defer close(release)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			start := time.Now()
			done := make(chan error, 1)
			go func() {
				_, err := Dial(ctx, dest, cfg)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), "unexpected HTTP status") {
					t.Fatalf("unexpected result: %v", err)
				}
				t.Logf("Dial including handshake: %v", time.Since(start))
			case <-ctx.Done():
				t.Fatal("Dial waited for the error body")
			}
		})
	}
}

func TestHrayStreamResponseHeaderLimit(t *testing.T) {
	for _, limit := range []int32{0, 1024, 4096} {
		dest, cfg := testH2Relay(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Test", strings.Repeat("x", 2048))
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		})
		cfg.ProtocolSettings.(*Config).MaxHeaderBytes = limit
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		c, err := Dial(ctx, dest, cfg)
		cancel()
		if c != nil {
			c.Close()
		}
		if (err != nil) != (limit == 1024) || errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("limit=%d, Dial returned %v", limit, err)
		}
	}
}

func TestHrayStreamDeadlinesAreLocal(t *testing.T) {
	cert, key := testCertificate(t)
	accepted := make(chan stat.Connection, 2)
	port := xnet.Port(freeTCPPort(t))
	l, err := Listen(t.Context(), xnet.LocalHostIP, port, transportSettings(true, "", cert, key),
		func(_ context.Context, c stat.Connection) { accepted <- c })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := transportSettings(false, "", cert, key)
	dial := func() (stat.Connection, stat.Connection) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel() // Dial's context must not own an established stream.
		c, err := Dial(ctx, xnet.TCPDestination(xnet.LocalHostIP, port), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		select {
		case s := <-accepted:
			t.Cleanup(func() { s.Close() })
			return c, s
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return nil, nil
		}
	}
	a, sa := dial()
	b, sb := dial()
	if a.LocalAddr().String() != b.LocalAddr().String() {
		t.Fatal("expected multiplexed streams")
	}
	read := func(c stat.Connection, want string) {
		t.Helper()
		buf := make([]byte, 1)
		done := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(c, buf)
			done <- err
		}()
		if want == "" {
			if err := c.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
		}
		select {
		case err := <-done:
			if want == "" {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("want stream timeout, got %v", err)
				}
			} else if err != nil || string(buf) != want {
				t.Fatalf("want %q, got %q: %v", want, buf, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blocked stream read")
		}
	}
	read(a, "")
	if err := a.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := sa.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	read(a, "a")
	if err := a.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := a.Write([]byte("x")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expired upload: n=%d err=%v", n, err)
	}
	if err := a.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	read(sa, "y")
	read(sa, "") // inbound handshake timeout via net/http's stream controller
	sa.Close()
	if _, err := b.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	read(sb, "b")
	if _, err := sb.Write([]byte("c")); err != nil {
		t.Fatal(err)
	}
	read(b, "c")
}

func TestHrayStandaloneSessionPolicy(t *testing.T) {
	dest, cfg := testH2Relay(t, http.NotFound)
	tc := cfg.SecuritySettings.(*xraytls.Config)
	for _, enabled := range []bool{false, true} {
		tc.EnableSessionResumption = enabled
		cache := newClientSessions(nil, true)
		for i := range 2 {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			c, err := dialStrictTLS(ctx, dest, cfg.ProtocolSettings.(*Config), cfg, tc, tc.GetTLSConfig(), cache)
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			state := c.(*xraytls.UConn).ConnectionState()
			c.Close()
			if state.Version != tls.VersionTLS12 || state.NegotiatedProtocol != "h2" || state.DidResume != (enabled && i == 1) {
				t.Errorf("enabled=%t dial=%d TLS=%x ALPN=%q resumed=%t", enabled, i, state.Version, state.NegotiatedProtocol, state.DidResume)
			}
		}
	}
}
