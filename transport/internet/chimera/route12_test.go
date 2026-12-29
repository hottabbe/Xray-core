package chimera

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/transport/internet"
)

func route12TestCertificate(t *testing.T) (gotls.Certificate, *x509.CertPool, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "entry.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"entry.test"},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	pin := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return gotls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, pool, hex.EncodeToString(pin[:])
}

func TestHrayRoute12ValidateAndSign(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	keyString := base64.RawURLEncoding.EncodeToString(key)
	pin := hex.EncodeToString(bytes.Repeat([]byte{3}, 32))
	config := &Route12{Version: 1, Sni: "max.ru", Key: keyString, SpkiSha256: []string{pin}, Direct: "full-or-resume", Offer: "browser"}
	if err := validateRoute12(config); err != nil {
		t.Fatalf("valid route12 rejected: %v", err)
	}
	plan, err := parseRoute12Plan(config, "entry.test")
	if err != nil {
		t.Fatal(err)
	}
	for _, offer := range []string{"browser", "no-1.3-offer"} {
		clientConn, peer := net.Pipe()
		defer clientConn.Close()
		defer peer.Close()
		plan.offer = offer
		ucfg := &utls.Config{ServerName: plan.sni, InsecureServerNameToVerify: plan.verifyName}
		var client *utls.UConn
		if offer == "no-1.3-offer" {
			client = utls.UClient(clientConn, ucfg, utls.HelloCustom)
			if err := client.ApplyPreset(route12HelloSpec()); err != nil {
				t.Fatal(err)
			}
		} else {
			client = utls.UClient(clientConn, ucfg, utls.HelloChrome_155)
		}
		if err := client.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		raw, err := route12SignClientHello(client, plan.key, time.Unix(3000, 0))
		if err != nil {
			t.Fatal(err)
		}
		hello := utls.UnmarshalClientHello(raw)
		if hello == nil || hello.ServerName != "max.ru" || len(hello.SessionId) != 32 {
			t.Fatalf("unexpected ClientHello: %+v", hello)
		}
		cleared, err := route12ZeroSessionID(raw)
		if err != nil {
			t.Fatal(err)
		}
		want := route12Tag(key, 100, cleared)
		if !hmac.Equal(hello.SessionId, want) {
			t.Fatal("SID-MAC mismatch")
		}
		if offer == "browser" {
			found13 := false
			for _, version := range hello.SupportedVersions {
				if version == 0x0304 {
					found13 = true
				}
			}
			if !found13 || len(hello.KeyShares) == 0 {
				t.Fatal("browser offer lost TLS 1.3 proposal or key_share")
			}
		} else if len(hello.KeyShares) != 0 || !slices.Equal(hello.SupportedVersions, []uint16{0x0303}) {
			t.Fatal("no-1.3-offer leaked TLS 1.3 offer")
		}
		tampered := bytes.Clone(raw)
		tampered[len(tampered)-1] ^= 1
		if hmac.Equal(hello.SessionId, route12Tag(key, 100, mustZero(t, tampered))) {
			t.Fatal("tampered ClientHello still matched")
		}
	}
}

func mustZero(t *testing.T, raw []byte) []byte {
	t.Helper()
	cleared, err := route12ZeroSessionID(raw)
	if err != nil {
		t.Fatal(err)
	}
	return cleared
}

func TestHrayRoute12Handshake(t *testing.T) {
	cert, roots, pin := route12TestCertificate(t)
	key := bytes.Repeat([]byte{9}, 32)
	keyString := base64.RawURLEncoding.EncodeToString(key)
	for _, offer := range []string{"browser", "no-1.3-offer"} {
		t.Run(offer, func(t *testing.T) {
			clientRaw, serverRaw := net.Pipe()
			defer clientRaw.Close()
			defer serverRaw.Close()
			done := make(chan error, 1)
			go func() {
				defer serverRaw.Close()
				_ = serverRaw.SetDeadline(time.Now().Add(5 * time.Second))
				header := make([]byte, 5)
				if _, err := io.ReadFull(serverRaw, header); err != nil {
					done <- err
					return
				}
				length := int(binary.BigEndian.Uint16(header[3:5]))
				record := make([]byte, 5+length)
				copy(record, header)
				if _, err := io.ReadFull(serverRaw, record[5:]); err != nil {
					done <- err
					return
				}
				hello := utls.UnmarshalClientHello(record[5:])
				if hello == nil || hello.ServerName != "max.ru" {
					done <- io.ErrUnexpectedEOF
					return
				}
				cleared, err := route12ZeroSessionID(record[5:])
				if err != nil {
					done <- err
					return
				}
				if !hmac.Equal(hello.SessionId, route12Tag(key, time.Now().Unix()/30, cleared)) &&
					!hmac.Equal(hello.SessionId, route12Tag(key, time.Now().Unix()/30-1, cleared)) &&
					!hmac.Equal(hello.SessionId, route12Tag(key, time.Now().Unix()/30+1, cleared)) {
					done <- io.ErrUnexpectedEOF
					return
				}
				replay := &route12ReplayConn{Conn: serverRaw, prefix: record}
				server := gotls.Server(replay, &gotls.Config{
					MinVersion:   gotls.VersionTLS12,
					MaxVersion:   gotls.VersionTLS12,
					Certificates: []gotls.Certificate{cert},
					NextProtos:   []string{"h2"},
					CipherSuites: []uint16{gotls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
				})
				if err := server.Handshake(); err != nil {
					done <- err
					return
				}
				buf := make([]byte, 4)
				_, err = io.ReadFull(server, buf)
				if err == nil && string(buf) != "ping" {
					err = io.ErrUnexpectedEOF
				}
				if err == nil {
					_, err = server.Write([]byte("pong"))
				}
				done <- err
			}()
			gotlsConfig := &gotls.Config{
				ServerName: "entry.test",
				RootCAs:    roots,
				NextProtos: []string{"h2"},
				MinVersion: gotls.VersionTLS12,
				MaxVersion: gotls.VersionTLS12,
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn, err := dialRoute12(ctx, clientRaw, gotlsConfig, &Route12{
				Version: 1, Sni: "max.ru", Key: keyString, SpkiSha256: []string{pin}, Offer: offer,
			}, utls.NewLRUClientSessionCache(4))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			uconn := conn.(*utls.UConn)
			if uconn.ConnectionState().Version != gotls.VersionTLS12 || uconn.ConnectionState().NegotiatedProtocol != "h2" {
				t.Fatalf("unexpected state: %+v", uconn.ConnectionState())
			}
			if _, err := conn.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 4)
			if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "pong" {
				t.Fatalf("echo = %q, %v", buf, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

type route12ReplayConn struct {
	net.Conn
	prefix []byte
}

// Capture the real client flight, including record boundaries, rather than
// inspecting only the preset before HandshakeContext rebuilds it.
type route12WireConn struct {
	net.Conn
	wire bytes.Buffer
}

func (c *route12WireConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.wire.Write(p[:n])
	return n, err
}

func TestHrayRoute12BreakerSessionScopeAndRecords(t *testing.T) {
	cert, roots, pin := route12TestCertificate(t)
	serverTLS := &gotls.Config{
		MinVersion: gotls.VersionTLS12, MaxVersion: gotls.VersionTLS12,
		Certificates: []gotls.Certificate{cert}, NextProtos: []string{"h2"},
	}
	clientTLS := &gotls.Config{ServerName: "entry.test", RootCAs: roots}
	payload := bytes.Repeat([]byte{9}, 16<<10)
	for _, offer := range []string{route12OfferBrowser, route12OfferNoTLS13} {
		t.Run(offer, func(t *testing.T) {
			cfg := &Route12{Version: 1, Sni: "site.test", Offer: offer, SpkiSha256: []string{pin},
				Key: hex.EncodeToString(bytes.Repeat([]byte{6}, 32))}
			profile := &internet.MemoryStreamConfig{}
			var lastSID []byte
			dial := func(profile *internet.MemoryStreamConfig, dest string, resume, reject bool) {
				t.Helper()
				c, s := net.Pipe()
				defer c.Close()
				defer s.Close()
				_ = s.SetDeadline(time.Now().Add(4 * time.Second))
				done := make(chan error, 1)
				go func() {
					defer s.Close()
					server := gotls.Server(s, serverTLS)
					b := make([]byte, len(payload))
					_, err := io.ReadFull(server, b)
					if err == nil && !bytes.Equal(b, payload) {
						err = io.ErrUnexpectedEOF
					}
					done <- err
				}()
				wire := &route12WireConn{Conn: c}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				conn, err := dialRoute12(ctx, wire, clientTLS, cfg, route12BreakerCache(profile, dest, cfg).standard)
				if reject {
					if err == nil || !strings.Contains(err.Error(), "SPKI pin mismatch") || <-done == nil {
						t.Fatalf("want SPKI rejection on resumption, got %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				state := conn.(*utls.UConn).ConnectionState()
				if state.DidResume != resume || state.Version != gotls.VersionTLS12 || state.NegotiatedProtocol != "h2" {
					t.Fatalf("resume=%t version=%x alpn=%q", state.DidResume, state.Version, state.NegotiatedProtocol)
				}
				first := wire.wire.Bytes()
				if len(first) < 5 || 5+int(binary.BigEndian.Uint16(first[3:])) > len(first) {
					t.Fatal("incomplete client flight")
				}
				ch := utls.UnmarshalClientHello(first[5 : 5+int(binary.BigEndian.Uint16(first[3:]))])
				if ch == nil || len(ch.SessionId) != 32 || bytes.Equal(lastSID, ch.SessionId) || (len(ch.SessionTicket) > 0) != resume {
					t.Fatal("expected fresh SID and a ticket only for resumption")
				}
				lastSID = bytes.Clone(ch.SessionId)
				wire.wire.Reset()
				if _, err := conn.Write(payload); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				data := wire.wire.Bytes()
				if len(data) < 5 || data[0] != 23 || int(binary.BigEndian.Uint16(data[3:]))+5 != len(data) {
					t.Fatal("uTLS split a single full-size DATA write")
				}
			}
			dial(profile, "a", false, false)
			dial(profile, "a", true, false)
			dial(profile, "b", false, false)
			dial(&internet.MemoryStreamConfig{}, "a", false, false)
			clientTLS.SessionTicketsDisabled = true
			dial(profile, "a", false, false)
			clientTLS.SessionTicketsDisabled = false
			cfg.SpkiSha256 = []string{hex.EncodeToString(make([]byte, 32))}
			dial(profile, "a", true, true)
		})
	}
}

func TestHrayRoute12RejectsOtherProtocols(t *testing.T) {
	cert, roots, _ := route12TestCertificate(t)
	for _, tt := range []struct {
		version uint16
		alpn    string
	}{{gotls.VersionTLS13, "h2"}, {gotls.VersionTLS12, "http/1.1"}} {
		c, s := net.Pipe()
		_ = s.SetDeadline(time.Now().Add(3 * time.Second))
		server := gotls.Server(s, &gotls.Config{
			MinVersion: tt.version, MaxVersion: tt.version, NextProtos: []string{tt.alpn},
			Certificates: []gotls.Certificate{cert},
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer s.Close()
			_ = server.Handshake()
		}()
		cache := utls.NewLRUClientSessionCache(1)
		_, err := dialRoute12(t.Context(), c, &gotls.Config{ServerName: "entry.test", RootCAs: roots},
			&Route12{Version: 1, Sni: "site.test", Key: hex.EncodeToString(make([]byte, 32))}, cache)
		c.Close()
		<-done
		if _, cached := cache.Get("site.test"); cached || err == nil || !strings.Contains(err.Error(), "requires TLS 1.2 and h2") {
			t.Fatalf("TLS %x %s: err=%v cached=%t", tt.version, tt.alpn, err, cached)
		}
	}
}

func (c *route12ReplayConn) Read(p []byte) (int, error) {
	if len(c.prefix) != 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
