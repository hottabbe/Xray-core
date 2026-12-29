package chimera

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"weak"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
	"golang.org/x/net/http2"
)

func TestHrayStreamBackpressure(t *testing.T) {
	cert, key := testCertificate(t)
	port := xnet.Port(freeTCPPort(t))
	accepted := make(chan stat.Connection, 2)
	l, err := Listen(t.Context(), xnet.LocalHostIP, port, transportSettings(true, "", cert, key),
		func(_ context.Context, c stat.Connection) { accepted <- c })
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := transportSettings(false, "", cert, key)
	defer runtime.KeepAlive(cfg)
	dial := func(t *testing.T) (net.Conn, net.Conn) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		c, err := Dial(ctx, xnet.TCPDestination(xnet.LocalHostIP, port), cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		select {
		case s := <-accepted:
			return c, s
		case <-ctx.Done():
			t.Fatal(ctx.Err())
			return nil, nil
		}
	}
	b, sb := dial(t)
	check := func(t *testing.T) {
		t.Helper()
		for _, pair := range [][2]net.Conn{{sb, b}, {b, sb}} {
			if err := pair[1].SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := pair[0].Write([]byte("ok")); err != nil {
				t.Fatal(err)
			}
			var data [2]byte
			if _, err := io.ReadFull(pair[1], data[:]); err != nil || string(data[:]) != "ok" {
				t.Fatalf("neighbor: %q, %v", data, err)
			}
			if err := pair[1].SetReadDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Run("upload", func(t *testing.T) {
		a, sa := dial(t)
		if a.LocalAddr().String() != b.LocalAddr().String() {
			t.Fatal("expected a single TLS connection")
		}
		// Exhaust the stream window without reading its request body.
		// A partial pipe Write can include a frame waiting for credit.
		payload := make([]byte, 2<<20)
		rand.Read(payload)
		if err := a.SetWriteDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		n, err := a.Write(payload)
		if n == 0 || n >= len(payload) || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("expected partial upload and timeout, got %d: %v", n, err)
		}
		if err := a.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		check(t)
		if err := sa.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		done := make(chan error, 1)
		go func() { _, err := a.Write(payload[n:]); done <- err }()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(sa, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("resumed upload: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		t.Logf("upload: %v", time.Since(start))
	})
	window := bytes.Repeat([]byte{7}, 6<<20)
	for _, mode := range []string{"resume", "deadline", "close", "tail"} {
		t.Run(mode, func(t *testing.T) {
			a, sa := dial(t)
			if a.LocalAddr().String() != b.LocalAddr().String() {
				t.Fatal("expected a single TLS connection")
			}
			// Write the short remainder separately so it is flushed immediately.
			k := len(window) / downlinkBatchSize * downlinkBatchSize
			for _, block := range [][]byte{window[:k], window[k:]} {
				if n, err := sa.Write(block); err != nil || n != len(block) {
					t.Fatalf("fill: %d, %v", n, err)
				}
			}
			// No credit left. Exercise both a synchronous Write and a
			// buffered tail whose timer may already be inside Flush.
			done := make(chan error, 1)
			if mode == "tail" {
				if _, err := sa.Write(window[:4096]); err != nil {
					t.Fatal(err)
				}
			} else {
				go func() { _, err := sa.Write([]byte("x")); done <- err }()
			}
			select {
			case err := <-done:
				t.Fatalf("unexpected progress without credit: %v", err)
			case <-time.After(20 * time.Millisecond):
			}
			check(t)
			start := time.Now()
			switch mode {
			case "resume":
				if err := a.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
					t.Fatal(err)
				}
				got := make([]byte, len(window)+1)
				if _, err := io.ReadFull(a, got); err != nil || !bytes.Equal(window, got[:len(window)]) || got[len(window)] != 'x' {
					t.Fatalf("resumed download: %v", err)
				}
			case "deadline":
				if err := sa.SetWriteDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
					t.Fatal(err)
				}
			default:
				closed := make(chan error, 1)
				go func() { closed <- sa.Close() }()
				select {
				case err := <-closed:
					if err == nil {
						t.Error("discarded write without reporting a failure")
					}
				case <-time.After(2 * time.Second):
					t.Fatal("Close blocked behind exhausted stream window")
				}
			}
			if mode != "tail" {
				select {
				case err := <-done:
					if (err == nil) != (mode == "resume") || (mode == "deadline" && !errors.Is(err, os.ErrDeadlineExceeded)) {
						t.Errorf("blocked Write returned %v", err)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("Write did not return")
				}
			}
			t.Logf("%s: %v", mode, time.Since(start))
			check(t)
		})
	}
}

func TestHrayStreamRetry(t *testing.T) {
	cert, key := testCertificate(t)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"goaway", "refused", "overload", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
				MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
				NextProtos: []string{"h2"}, Certificates: []tls.Certificate{pair},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			second, stop := context.WithCancel(ctx)
			defer stop()
			var attempts atomic.Int32
			serve := func(c net.Conn) {
				defer c.Close()
				interrupt := context.AfterFunc(ctx, func() { c.Close() })
				defer interrupt()
				if _, err := io.CopyN(io.Discard, c, int64(len(http2.ClientPreface))); err != nil {
					return
				}
				fr := http2.NewFramer(c, c)
				fr.WriteSettings()
				for {
					frame, err := fr.ReadFrame()
					if err != nil {
						return
					}
					switch f := frame.(type) {
					case *http2.HeadersFrame:
						attempt := attempts.Add(1)
						switch {
						case mode == "cancel" && attempt == 2:
							stop()
						case mode == "goaway" && attempt == 2:
							fr.WriteGoAway(1, http2.ErrCodeNo, nil)
						case (mode == "refused" && attempt == 2) || (mode == "overload" && attempt >= 2):
							fr.WriteRSTStream(f.StreamID, http2.ErrCodeRefusedStream)
						default:
							fr.WriteHeaders(http2.HeadersFrameParam{StreamID: f.StreamID, EndHeaders: true, BlockFragment: []byte{0x88}}) // :status 200
						}
					case *http2.DataFrame:
						fr.WriteData(f.StreamID, false, f.Data())
					case *http2.PingFrame:
						if !f.IsAck() {
							fr.WritePing(true, f.Data)
						}
					}
				}
			}
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go serve(c)
				}
			}()
			cfg := transportSettings(false, "", cert, key)
			defer runtime.KeepAlive(cfg)
			dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(ln.Addr().(*net.TCPAddr).Port))
			a, err := Dial(ctx, dest, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			echo := func(c net.Conn) {
				t.Helper()
				if err := c.SetDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Write([]byte("ok")); err != nil {
					t.Fatal(err)
				}
				var reply [2]byte
				if _, err := io.ReadFull(c, reply[:]); err != nil || string(reply[:]) != "ok" {
					t.Fatalf("echo: %q, %v", reply, err)
				}
			}
			start := time.Now()
			b, err := Dial(second, dest, cfg)
			if b != nil {
				defer b.Close()
			}
			switch mode {
			case "cancel":
				if !errors.Is(err, context.Canceled) || attempts.Load() != 2 {
					t.Errorf("cancel: %v, attempts=%d", err, attempts.Load())
				}
			case "overload":
				if err == nil || !strings.Contains(err.Error(), "retry exhausted") || attempts.Load() != 3 {
					t.Errorf("expected bounded retry, got %v after %d requests", err, attempts.Load())
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				if (a.LocalAddr().String() != b.LocalAddr().String()) != (mode == "goaway") {
					t.Fatal("incorrect socket after retry")
				}
				echo(b)
			}
			t.Logf("%s: %v", mode, time.Since(start))
			echo(a)
		})
	}
}

func TestHrayRetireLiveProfile(t *testing.T) {
	t.Run("default", func(t *testing.T) { testRetireProfile(t, "", 1, false) })
	t.Run("feed", func(t *testing.T) { testRetireProfile(t, trafficMaxFeed, 2, false) })
	t.Run("stop outbound", func(t *testing.T) { testRetireProfile(t, trafficMaxChat, 1, true) })
}

func testRetireProfile(t *testing.T, profile string, sockets int, closeOwner bool) {
	cert, key := testCertificate(t)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	total := sockets
	if profile != "" {
		total++ // one non-pooled companion socket
	}
	opened := make(chan struct{}, total)
	closed := make(chan string, total)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		var b [1]byte
		for {
			if _, err := io.ReadFull(r.Body, b[:]); err != nil {
				return
			}
			_, _ = w.Write(b[:])
			w.(http.Flusher).Flush()
		}
	}))
	s.Config.ConnState = func(c net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			opened <- struct{}{}
		case http.StateClosed:
			closed <- c.RemoteAddr().String()
		}
	}
	s.EnableHTTP2 = true
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	s.StartTLS()
	defer s.Close()
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(s.Listener.Addr().(*net.TCPAddr).Port))
	cfg := transportSettings(false, "", cert, key)
	cfg.ProtocolSettings.(*Config).TrafficProfile = profile
	owner, stop := context.WithCancel(t.Context())
	defer stop()
	if closeOwner {
		cfg.FinalMask.OwnerCtx = owner
	}
	k := clientKey{weak.Make(cfg), dest.String()}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	a, err := Dial(ctx, dest, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := Dial(ctx, dest, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if (a.LocalAddr().String() == b.LocalAddr().String()) != (sockets == 1) {
		t.Fatal("wrong number of pooled connections")
	}
	for range total {
		select {
		case <-opened:
		case <-ctx.Done():
			t.Fatal("missing data or companion socket")
		}
	}
	if closeOwner {
		defer runtime.KeepAlive(cfg)
		stop()
	} else {
		runtime.KeepAlive(cfg)
		cfg = nil
		for {
			runtime.GC()
			if _, ok := clientPool.Load(k); !ok && k.profile.Value() == nil {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("pool retained unreachable profile")
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	if profile != "" {
		select {
		case addr := <-closed:
			if addr == a.LocalAddr().String() || addr == b.LocalAddr().String() {
				t.Fatal("retirement closed a live data socket instead of the companion")
			}
		case <-ctx.Done():
			t.Fatal("companion survived profile retirement")
		}
	}
	a.Close()
	if err := b.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	var data [1]byte
	if _, err := io.ReadFull(b, data[:]); err != nil || data[0] != 'b' {
		t.Fatalf("active stream interrupted by cleanup: %q, %v", data, err)
	}
	b.Close()
	for range sockets {
		select {
		case <-closed:
		case <-time.After(2 * time.Second):
			t.Fatal("retired TLS connection still open after last stream")
		}
	}
}
