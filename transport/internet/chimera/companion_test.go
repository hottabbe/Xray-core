package chimera

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	chimerah2 "golang.org/x/net/http2/chimera"
)

// Observe below TLS. Neither read boundaries nor application Write sizes
// alone prove the sizes of encrypted records.
type companionWire struct {
	net.Conn
	mu    sync.Mutex
	sizes []int
}

func (c *companionWire) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.sizes = append(c.sizes, len(p))
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func (c *companionWire) takeSizes() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	recorded := c.sizes
	c.sizes = nil
	return recorded
}

func TestHrayCompanionLifetimeAndRecords(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cert, roots, pin := route12TestCertificate(t)
		up, down := net.Pipe()
		defer up.Close()
		defer down.Close()
		client := &companionWire{Conn: up}
		server := &companionWire{Conn: down}
		const token = "test-token"
		go func() {
			secured := tls.Server(server, &tls.Config{
				Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true,
				MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			})
			conn := &tunnelConn{Conn: secured, token: token}
			defer conn.Close()
			if n, err := conn.Read(make([]byte, 24)); n != 0 || err == nil {
				t.Error("control message reached HTTP")
			}
		}()
		dials := 0
		tr := &chimerah2.Transport{
			IdleConnTimeout: 75 * time.Second,
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				dials++
				if dials != 1 {
					return nil, errors.New("extra dial")
				}
				return dialRoute12(ctx, client, &tls.Config{
					RootCAs: roots, ServerName: "entry.test", SessionTicketsDisabled: true,
					MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
				}, &Route12{Version: 1, Direct: RouteTLS13Full, Sni: "entry.test",
					Key: strings.Repeat("07", 32), SpkiSha256: []string{pin}}, nil)
			},
		}
		pool := newStreamPool(trafficMaxFeed, tr)
		defer pool.retire()
		_, release := pool.reserve(func() {})
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() { pool.startCompanion(token) })
		}
		wg.Wait()
		synctest.Wait()
		for i := 0; i < 3; i++ {
			sent, received := client.takeSizes(), server.takeSizes()
			if dials != 1 || len(sent) == 0 || len(received) == 0 ||
				sent[len(sent)-1] != 46 || received[len(received)-1] != 32 ||
				(i > 0 && (len(sent) != 1 || len(received) != 1)) {
				t.Fatalf("round %d: dials=%d TLS writes=%v/%v", i+1, dials, sent, received)
			}
			if i == 2 {
				break
			}
			if i == 0 {
				release()
			}
			time.Sleep(29 * time.Second)
			synctest.Wait()
		}
		time.Sleep(18 * time.Second)
		synctest.Wait()
		if pool.stop != nil || dials != 1 {
			t.Fatal("control exchange renewed the pool's idle budget")
		}
	})
}

func TestHrayCompanionRejectsInvalidExchange(t *testing.T) {
	cert, roots, _ := route12TestCertificate(t)
	for _, mode := range []string{"wrong-token", "old-round", "wrong-receipt"} {
		t.Run(mode, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			client.SetDeadline(time.Now().Add(3 * time.Second))
			go func() {
				c := tls.Server(server, &tls.Config{
					Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true,
					MinVersion: tls.VersionTLS13,
				})
				defer c.Close()
				if mode == "wrong-receipt" {
					var request [24]byte
					if _, err := io.ReadFull(c, request[:]); err == nil {
						state := c.ConnectionState()
						proof, err := companionProof(state.ExportKeyingMaterial, "token", 1, request[:8])
						if err != nil {
							t.Error(err)
							return
						}
						proof[16] ^= 1
						c.Write(proof[16:])
					}
					return
				}
				_, _ = (&tunnelConn{Conn: c, token: "token"}).Read(make([]byte, 32))
			}()
			c := tls.Client(client, &tls.Config{RootCAs: roots, ServerName: "entry.test", MinVersion: tls.VersionTLS13})
			if err := c.Handshake(); err != nil {
				t.Fatal(err)
			}
			state := c.ConnectionState()
			if mode != "wrong-receipt" {
				if err := expectTunnelGreeting(t.Context(), c); err != nil {
					t.Fatal(err)
				}
			}
			token := "token"
			if mode == "old-round" {
				if err := exchangeCompanion(c, state.ExportKeyingMaterial, token, 1); err != nil {
					t.Fatal(err)
				}
			} else if mode == "wrong-token" {
				token = "other-token"
			}
			err := exchangeCompanion(c, state.ExportKeyingMaterial, token, 1)
			if err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("failed to reject %s: %v", mode, err)
			}
			if mode == "wrong-receipt" && !strings.Contains(err.Error(), "invalid companion receipt") {
				t.Fatal(err)
			}
		})
	}
}
