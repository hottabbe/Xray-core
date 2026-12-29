package chimera

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/retry"
	"golang.org/x/net/http2"
	chimerah2 "golang.org/x/net/http2/chimera"
)

func TestHrayOpenBudget(t *testing.T) {
	for _, stage := range []string{"TLS", "headers"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			dest, settings := testH2Relay(t, func(w http.ResponseWriter, r *http.Request) {
				<-r.Context().Done()
			})
			if stage == "TLS" {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				dest.Port = xnet.Port(ln.Addr().(*net.TCPAddr).Port)
			}
			settings.ProtocolSettings.(*Config).OpenTimeoutMs = 1000
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			start := time.Now()
			tries := 0
			err := retry.Timed(3, 0).On(func() error {
				tries++
				_, err := Dial(ctx, dest, settings)
				return err
			})
			if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, retry.ErrNoRetry) ||
				ctx.Err() != nil || tries != 1 || time.Since(start) < time.Second {
				t.Fatalf("tries=%d, elapsed=%v: %v", tries, time.Since(start), err)
			}
		})
	}
}

func TestHraySilentReuse(t *testing.T) {
	for _, mode := range []string{"silent", "progress", "rejection"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			ready := make(chan struct{})
			release := make(chan struct{})
			dest, settings := testH2Relay(t, func(w http.ResponseWriter, r *http.Request) {
				switch calls.Add(1) {
				case 1:
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					if mode == "progress" {
						select {
						case <-ready:
						case <-r.Context().Done():
							return
						}
						for range 7 {
							time.Sleep(100 * time.Millisecond)
							_, _ = w.Write([]byte("p"))
							w.(http.Flusher).Flush()
						}
						close(release)
					}
				case 2:
					close(ready)
					switch mode {
					case "silent":
						if n, _ := io.Copy(io.Discard, r.Body); n != 0 {
							t.Errorf("sent %d bytes before response", n)
						}
						return
					case "progress":
						<-release
					case "rejection":
						w.WriteHeader(403)
						return
					}
					fallthrough
				default:
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
				}
				var b [1]byte
				if _, err := io.ReadFull(r.Body, b[:]); err == nil {
					_, _ = w.Write(b[:])
					w.(http.Flusher).Flush()
				}
			})
			cfg := settings.ProtocolSettings.(*Config)
			cfg.OpenTimeoutMs, cfg.ReuseTimeoutMs = 3000, 500
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			first, err := Dial(ctx, dest, settings)
			if err != nil {
				t.Fatal(err)
			}
			defer first.Close()
			second, err := Dial(ctx, dest, settings)
			cancel()
			if mode == "rejection" {
				if err == nil || calls.Load() != 2 {
					t.Fatalf("replayed rejection: %v calls=%d", err, calls.Load())
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()
			changed := first.LocalAddr().String() != second.LocalAddr().String()
			if changed != (mode == "silent") || calls.Load() != map[string]int32{"silent": 3, "progress": 2}[mode] {
				t.Fatalf("changed socket=%v calls=%d", changed, calls.Load())
			}
			for i, c := range []net.Conn{first, second} {
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Write([]byte("!")); err != nil {
					t.Fatal(err)
				}
				want := "!"
				if i == 0 && mode == "progress" {
					want = "ppppppp!"
				}
				got := make([]byte, len(want))
				if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
					t.Fatalf("stream %d after dial cancellation: %q, %v", i, got, err)
				}
			}
		})
	}
}

func testUploadClient(handler http.HandlerFunc) breakerClient {
	return breakerClient{
		cfg: &Config{BreakerPipeline: true}, authority: "relay.test",
		url: url.URL{Scheme: "https", Host: "relay.test", Path: "/"},
		h2:  &chimerah2.Transport{},
		dial: func(context.Context) (net.Conn, error) {
			client, server := net.Pipe()
			go (&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: handler})
			return client, nil
		},
	}
}

func TestHrayBreakerPipeline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ack := make(chan struct{})
		var posts, dials atomic.Int32
		client := testUploadClient(func(w http.ResponseWriter, r *http.Request) {
			n := posts.Add(1)
			seq := r.URL.Query().Get("seq")
			b, err := io.ReadAll(r.Body)
			if err != nil || len(b) != breakerMaxChunk || !bytes.Equal(b, bytes.Repeat([]byte(seq), breakerMaxChunk)) {
				t.Errorf("incorrect body for seq %s: %v", seq, err)
			}
			if n == 1 {
				panic(http.ErrAbortHandler) // peer lost the first ACK
			}
			if n == 2 {
				<-ack
			}
			w.WriteHeader(http.StatusNoContent)
		})
		dial := client.dial
		client.dial = func(ctx context.Context) (net.Conn, error) {
			dials.Add(1)
			return dial(ctx)
		}
		app, worker := net.Pipe()
		defer worker.Close()
		done := make(chan struct{})
		go func() { client.upload(t.Context(), worker, "stream"); close(done) }()
		synctest.Wait()
		if dials.Load() != 0 {
			t.Fatal("speculative dial on idle stream")
		}
		for _, data := range []string{"0", "1"} {
			if _, err := app.Write(bytes.Repeat([]byte(data), breakerMaxChunk)); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if dials.Load() != 3 || posts.Load() != 2 {
			t.Fatalf("want two dials + retry, no second POST before ACK: dials=%d posts=%d", dials.Load(), posts.Load())
		}
		close(ack)
		app.Close()
		<-done
		if dials.Load() != 3 || posts.Load() != 3 {
			t.Fatalf("dials=%d posts=%d", dials.Load(), posts.Load())
		}
	})
}

func TestHrayBreakerPipelineFailure(t *testing.T) {
	for _, mode := range []string{"rejected", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client := testUploadClient(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if mode == "cancelled" {
					cancel()
				}
				w.WriteHeader(403)
			})
			app, worker := net.Pipe()
			defer app.Close()
			defer worker.Close()
			done := make(chan struct{})
			go func() { client.upload(ctx, worker, "stream"); close(done) }()
			if _, err := app.Write(make([]byte, breakerMaxChunk)); err != nil {
				t.Fatal(err)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("stuck reading next chunk")
			}
		})
	}
}

// Model equal setup and ACK costs; the network A/B uses actual TLS and netem.
func BenchmarkHrayBreakerUpload(b *testing.B) {
	for _, mode := range []string{"serial", "pipeline"} {
		b.Run(mode, func(b *testing.B) {
			client := testUploadClient(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				time.Sleep(3 * time.Millisecond)
				w.WriteHeader(204)
			})
			client.cfg.BreakerPipeline = mode == "pipeline"
			dial := client.dial
			client.dial = func(ctx context.Context) (net.Conn, error) {
				time.Sleep(3 * time.Millisecond)
				return dial(ctx)
			}
			payload := make([]byte, 8*breakerMaxChunk)
			b.SetBytes(int64(len(payload)))
			for b.Loop() {
				app, worker := net.Pipe()
				go func() {
					if _, err := app.Write(payload); err != nil {
						b.Error(err)
					}
					app.Close()
				}()
				client.upload(b.Context(), worker, "bench")
				worker.Close()
			}
		})
	}
}
