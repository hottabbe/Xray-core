// Loopback probes against the Go Xray and net/http implementations.
// Run from the repository root with go test ./rust/crates/xrustcore-dns/tests/oracle.
package oracle

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/miekg/dns"
	xraydns "github.com/xtls/xray-core/app/dns"
	dnstypes "github.com/xtls/xray-core/app/dns/types"
	xraylog "github.com/xtls/xray-core/common/log"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/main/confloader"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/xdns"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/net/http/httpproxy"
	"golang.org/x/net/http2"
)

func clearH2(t *testing.T, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connections sync.Map
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			connections.Store(conn, true)
			go func() {
				defer connections.Delete(conn)
				defer conn.Close()
				new(http2.Server).ServeConn(conn, &http2.ServeConnOpts{Handler: handler})
			}()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		<-done
		connections.Range(func(conn, _ any) bool {
			conn.(net.Conn).Close()
			return true
		})
	})
	return ln.Addr().String()
}

func TestDoHRedirectPoolsAndMissingLocation(t *testing.T) {
	var mu sync.Mutex
	peers := make(map[string]bool)
	count := 0
	answer := clearH2(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		peers[r.RemoteAddr] = true
		wire, _ := io.ReadAll(r.Body)
		req := new(dns.Msg)
		if err := req.Unpack(wire); err != nil || r.Method != "POST" {
			t.Errorf("method=%s, invalid replay: %v", r.Method, err)
			return
		}
		resp := new(dns.Msg).SetReply(req)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 7},
			A:   net.IPv4(192, 0, 2, 1),
		}}
		body, _ := resp.Pack()
		// Go passes the decoded body to DNS even with a non-DNS MIME type.
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		gz.Write(body)
		gz.Close()
	}))
	start := clearH2(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		count++
		switch {
		case r.URL.Path == "/empty":
			w.Header().Set("Location", "")
			w.WriteHeader(302)
		case count == 1:
			w.Header().Set("Location", "/repeat")
			w.WriteHeader(307)
		default:
			w.Header().Set("Location", "https://"+answer+"/answer")
			w.WriteHeader(308)
		}
	}))
	for _, path := range []string{"/repeat", "/empty"} {
		u, _ := url.Parse("h2c+local://" + start + path)
		s := xraydns.NewDoHNameServer(u, nil, true, true, false, 0, nil)
		defer s.Close()
		for _, domain := range []string{"one.test", "two.test"} {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			ips, ttl, err := s.QueryIP(ctx, domain, dnstypes.IPOption{IPv4Enable: true})
			cancel()
			if path == "/empty" {
				if err == nil || len(ips) != 0 {
					t.Fatalf("empty Location: %v %d %v", ips, ttl, err)
				}
			} else if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" || ttl != 7 {
				t.Fatalf("redirect: %v %d %v", ips, ttl, err)
			}
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if count != 5 || len(peers) != 1 {
		t.Fatalf("initial requests=%d, redirected connections=%v", count, peers)
	}
}

func TestECHRedirectReusesConnection(t *testing.T) {
	var mu sync.Mutex
	var requests []string
	var answer []byte
	var peer string
	addr := clearH2(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requests = append(requests, r.Method)
		if peer == "" {
			peer = r.RemoteAddr
		} else if r.RemoteAddr != peer {
			t.Errorf("ECH redialed: %q, want %q", r.RemoteAddr, peer)
		}
		switch r.URL.Path {
		case "/start":
			wire, _ := io.ReadAll(r.Body)
			req := new(dns.Msg)
			if err := req.Unpack(wire); err != nil {
				t.Error(err)
				return
			}
			resp := new(dns.Msg).SetReply(req)
			resp.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{
				Hdr:      dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 7},
				Priority: 1,
				Target:   ".",
				Value:    []dns.SVCBKeyValue{&dns.SVCBECHConfig{ECH: []byte{1, 2, 3}}},
			}}}
			answer, _ = resp.Pack()
			w.Header().Set("Location", "/answer")
			w.WriteHeader(303)
		case "/answer":
			if r.Header.Get("Content-Type") != "" || !strings.HasSuffix(r.Referer(), "/start") {
				t.Errorf("incorrect redirect headers: %v", r.Header)
			}
			w.Write(answer)
		}
	}))
	for _, name := range []string{"one.test", "two.test"} {
		ech, err := xraytls.QueryRecord(name, "h2c://"+addr+"/start", nil)
		if err != nil || !bytes.Equal(ech, []byte{1, 2, 3}) {
			t.Fatalf("ECH: %v %v", ech, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(requests, []string{"POST", "GET", "POST", "GET"}) {
		t.Fatal(requests)
	}
}

func localCertificate(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	ct, pin := cert.MustGenerate(nil, cert.CommonName("localhost"), cert.DNSNames("localhost"))
	pair, err := tls.X509KeyPair(ct.ToPEM())
	if err != nil {
		t.Fatal(err)
	}
	return pair, pin[:]
}

func TestXDNSFirefoxSettings(t *testing.T) {
	pair, pin := localCertificate(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	r, err := xdns.NewDOHResolver(context.Background(), &xdns.ResolverProto{
		Addr:   "https://" + ln.Addr().String() + "/dns-query",
		Worker: 1,
		TlsConfig: &xraytls.Config{
			PinnedPeerCertSha256: [][]byte{pin},
			NextProtocol:         []string{"h2"},
			Fingerprint:          "firefox",
		},
	}, &internet.MaskDialer{OwnerCtx: context.Background(), DialTCP: func(ctx context.Context, dest xraynet.Destination) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", dest.NetAddr())
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.Send([]byte("dns"))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(conn, preface); err != nil || string(preface) != http2.ClientPreface {
		t.Fatalf("preface = %q, %v", preface, err)
	}
	frame, err := http2.NewFramer(nil, conn).ReadFrame()
	settings, ok := frame.(*http2.SettingsFrame)
	if !ok {
		t.Fatalf("expected SETTINGS, got %v, %v", frame, err)
	}
	if window, _ := settings.Value(http2.SettingInitialWindowSize); window != 128<<10 {
		t.Fatalf("Firefox window size = %d", window)
	}
}

func TestXDNSDoHRedirectReplaysWithoutUserAgent(t *testing.T) {
	var mu sync.Mutex
	var peer string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		if r.ProtoMajor != 2 || r.Method != "POST" || r.UserAgent() != "" || string(body) != "query" {
			t.Errorf("XDNS request = %s %s, headers %v, body %q", r.Proto, r.Method, r.Header, body)
		}
		if r.Referer() == "" {
			peer = r.RemoteAddr
			w.Header().Set("Location", "/dns-query")
			w.WriteHeader(307)
		} else {
			if r.RemoteAddr != peer {
				t.Error("same-authority redirect opened another socket")
			}
			io.WriteString(w, "answer")
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	pin := sha256.Sum256(server.Certificate().Raw)
	r, err := xdns.NewDOHResolver(context.Background(), &xdns.ResolverProto{
		Addr: server.URL + "/dns-query", Worker: 1,
		TlsConfig: &xraytls.Config{PinnedPeerCertSha256: [][]byte{pin[:]}, NextProtocol: []string{"h2"}},
	}, &internet.MaskDialer{OwnerCtx: context.Background(), DialTCP: func(ctx context.Context, dest xraynet.Destination) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", dest.NetAddr())
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.Send([]byte("query"))
	reply := make(chan string, 1)
	go func() {
		b := make([]byte, 32)
		n, _ := r.Read(b)
		reply <- string(b[:n])
	}()
	select {
	case data := <-reply:
		if data != "answer" {
			t.Fatalf("XDNS answer = %q", data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("XDNS redirect timed out")
	}
}

func TestDoQBundledTrustRejectsPrivateCA(t *testing.T) {
	pair, _ := localCertificate(t)
	trustLocalCertificate(t, pair)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	u, _ := url.Parse(fmt.Sprintf("quic+local://localhost:%d", ln.Addr().(*net.UDPAddr).Port))
	s, err := xraydns.NewQUICNameServer(u, false, false, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, err = s.QueryIP(ctx, "one.test", dnstypes.IPOption{IPv4Enable: true})
	if err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected prompt certificate rejection, got %v", err)
	}
}

func trustLocalCertificate(t *testing.T, pair tls.Certificate) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "local-ca.pem")
	pem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	if err := os.WriteFile(path, pem, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", path)
}

func TestDoQWithOverlay(t *testing.T) {
	// Run only with a Go overlay replacing tls.Config{} with
	// tls.Config{UseSystemCa: true} in QUICNameServer.openConnection.
	if os.Getenv("XRUST_TEST_DOQ_OVERLAY") != "1" {
		t.Skip("requires a system-root overlay for the private loopback certificate")
	}
	pair, _ := localCertificate(t)
	trustLocalCertificate(t, pair)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"doq"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	u, _ := url.Parse(fmt.Sprintf("quic+local://localhost:%d", ln.Addr().(*net.UDPAddr).Port))
	s, err := xraydns.NewQUICNameServer(u, true, false, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	exchanges := make(chan error, 1)
	restart := make(chan struct{})
	go func() {
		exchanges <- doqServer(ctx, ln, restart)
	}()
	q := func(name string) ([]net.IP, uint32, error) {
		return s.QueryIP(ctx, name, dnstypes.IPOption{IPv4Enable: true})
	}
	if _, _, err := q("reset.test"); err == nil {
		t.Fatal("reset reported success")
	}
	assertAnswer := func(name string) {
		t.Helper()
		if ips, ttl, err := q(name); err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" || ttl != 7 {
			t.Fatalf("%s: %v %d %v", name, ips, ttl, err)
		}
	}
	assertAnswer("same-connection.test")
	<-restart
	// The close frame reaches the resolver asynchronously. The first
	// successful query after it must run on the next connection.
	for {
		ips, ttl, err := q("after-restart.test")
		if err == nil {
			if len(ips) != 1 || ttl != 7 {
				t.Fatalf("restart answer %v %d", ips, ttl)
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
	}
	if err := <-exchanges; err != nil {
		t.Fatal(err)
	}
}

func doqServer(ctx context.Context, ln *quic.Listener, restart chan struct{}) error {
	for i, names := range [][]string{{"reset.test.", "same-connection.test."}, {"after-restart.test."}} {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return err
		}
		for _, name := range names {
			stream, err := conn.AcceptStream(ctx)
			if err != nil {
				return err
			}
			stream.SetDeadline(time.Now().Add(2 * time.Second))
			var size uint16
			if err := binary.Read(stream, binary.BigEndian, &size); err != nil {
				return err
			}
			wire := make([]byte, size)
			if _, err := io.ReadFull(stream, wire); err != nil {
				return err
			}
			req := new(dns.Msg)
			if err := req.Unpack(wire); err != nil || req.Id != 0 || req.Question[0].Name != name {
				return fmt.Errorf("expected zero-ID %q, got %v (%v)", name, req, err)
			}
			if name == "reset.test." {
				stream.CancelWrite(1)
				continue
			}
			resp := new(dns.Msg).SetReply(req)
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 7},
				A:   net.IPv4(192, 0, 2, 1),
			}}
			body, _ := resp.Pack()
			if _, err := stream.Write(binary.BigEndian.AppendUint16(nil, uint16(len(body)))); err != nil {
				return err
			}
			if _, err := stream.Write(body); err != nil {
				return err
			}
			stream.Close()
		}
		if i == 0 {
			// Wait for the caller to accept the DNS answer before closing.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case restart <- struct{}{}:
				conn.CloseWithError(0, "restart")
			}
		}
	}
	return nil
}

func TestClassicUDPAnswersWithZeroTTL(t *testing.T) {
	addr, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer addr.Close()
	packets := make(chan int, 1)
	go func() {
		buf := make([]byte, 4096)
		for count := 0; ; count++ {
			addr.SetReadDeadline(time.Now().Add(time.Second))
			n, peer, err := addr.ReadFromUDP(buf)
			if err != nil {
				packets <- count
				return
			}
			req := new(dns.Msg)
			if err := req.Unpack(buf[:n]); err != nil {
				t.Error(err)
				packets <- count
				return
			}
			resp := new(dns.Msg).SetReply(req)
			resp.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
				A:   net.IPv4(192, 0, 2, 1),
			}}
			body, _ := resp.Pack()
			addr.WriteToUDP(body, peer)
		}
	}()
	u, _ := url.Parse("udp+local://" + addr.LocalAddr().String())
	s, err := xraydns.NewUDPNameServer(u, nil, true, false, false, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for range 2 {
		ips, ttl, err := s.QueryIP(ctx, "zero.test", dnstypes.IPOption{IPv4Enable: true})
		if err != nil || len(ips) != 1 || ttl != 1 {
			t.Fatalf("zero TTL: %v %d %v", ips, ttl, err)
		}
	}
	addr.Close()
	if count := <-packets; count != 1 {
		t.Fatalf("Go should cache the zero-TTL response for 1s, got %d queries", count)
	}
}

func TestControlPlaneHTTP(t *testing.T) {
	base, err := url.Parse(`https://origin.test/path\file?q=\raw`)
	if err != nil || base.EscapedPath() != "/path%5Cfile" || base.RawQuery != `q=\raw` {
		t.Fatalf("escaped URL path: %v, %v", base, err)
	}
	next, err := base.Parse(`\\other.test\file`)
	if err != nil || next.Host != "origin.test" || next.EscapedPath() != "/%5C%5Cother.test%5Cfile" {
		t.Fatalf("backslash redirect: %v, %v", next, err)
	}
	if _, err := base.Parse(`//other.test\file`); err == nil {
		t.Fatal("backslash in redirect authority")
	}

	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.UserAgent() != "Go-http-client/2.0" {
			t.Errorf("proto=%s user-agent=%q", r.Proto, r.UserAgent())
		}
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	resp, err := s.Client().Get(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		buf.WriteString("HTTP/1.1 407 VPN login required\r\nContent-Length: 0\r\n\r\n")
		buf.Flush()
	}))
	defer proxy.Close()
	u, _ := url.Parse(proxy.URL)
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
	_, err = client.Get("https://origin.test")
	if err == nil || !strings.HasSuffix(err.Error(), ": VPN login required") {
		t.Fatalf("CONNECT: %v", err)
	}
	cfg := httpproxy.Config{HTTPProxy: proxy.URL, NoProxy: "::ffff:192.0.2.0/120"}
	dst, _ := url.Parse("http://192.0.2.8/")
	if u, err := cfg.ProxyFunc()(dst); err != nil || u != nil {
		t.Fatalf("NO_PROXY: %v %v", u, err)
	}

	large := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 33 {
			w.Write(make([]byte, 1<<20))
		}
	}))
	defer large.Close()
	body, err := confloader.FetchHTTPContent(large.URL)
	if err != nil || len(body) != 33<<20 {
		t.Fatalf("Go config loader has no 32 MiB cap: got %d bytes, %v", len(body), err)
	}
}

func TestSOCKSProxyAuthMappedAddress(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for _, auth := range []bool{true, false} {
			conn, err := listener.Accept()
			if err != nil {
				t.Error(err)
				return
			}
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			want := []byte{5, 1, 0}
			if auth {
				want = []byte{5, 2, 0, 2}
			}
			greeting := make([]byte, len(want))
			if _, err := io.ReadFull(conn, greeting); err != nil || !bytes.Equal(greeting, want) {
				t.Errorf("SOCKS greeting %v, %v", greeting, err)
				conn.Close()
				return
			}
			if auth {
				conn.Write([]byte{5, 2})
				if n, _ := conn.Read(make([]byte, 1)); n > 0 {
					t.Error("empty username sent to the proxy")
				}
			} else {
				conn.Write([]byte{5, 0})
				request := make([]byte, 10)
				want := []byte{5, 1, 0, 1, 192, 0, 2, 1, 0, 80}
				if _, err := io.ReadFull(conn, request); err != nil || !bytes.Equal(request, want) {
					t.Errorf("SOCKS CONNECT %v, %v", request, err)
				}
			}
			conn.Close()
		}
	}()
	for _, spec := range []string{"socks5h://:password@", "socks5://"} {
		u, _ := url.Parse(spec + listener.Addr().String())
		client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
		_, err := client.Get("http://[::ffff:192.0.2.1]/")
		if err == nil || strings.Contains(spec, "@") && !strings.Contains(err.Error(), "invalid username/password") {
			t.Fatalf("%s: %v", spec, err)
		}
	}
}

func TestRefusedH2PostReplayed(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.EnableHTTP2 = true
	server.Config.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
		"h2": func(_ *http.Server, conn *tls.Conn, _ http.Handler) {
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			preface := make([]byte, len(http2.ClientPreface))
			if _, err := io.ReadFull(conn, preface); err != nil {
				t.Error(err)
				return
			}
			fr := http2.NewFramer(conn, conn)
			if err := fr.WriteSettings(); err != nil {
				t.Error(err)
				return
			}
			var body []byte
			var refused uint32
			for {
				frame, err := fr.ReadFrame()
				if err != nil {
					t.Error(err)
					return
				}
				switch frame := frame.(type) {
				case *http2.SettingsFrame:
					if !frame.IsAck() {
						fr.WriteSettingsAck()
					}
				case *http2.HeadersFrame:
					if refused == 0 {
						refused = frame.StreamID
						fr.WriteRSTStream(refused, http2.ErrCodeRefusedStream)
					}
				case *http2.DataFrame:
					if frame.StreamID == refused {
						continue
					}
					body = append(body, frame.Data()...)
					if frame.StreamEnded() {
						if string(body) != "replay me" {
							t.Errorf("replayed POST body %q", body)
						}
						fr.WriteHeaders(http2.HeadersFrameParam{
							StreamID: frame.StreamID, BlockFragment: []byte{0x88}, // :status 200
							EndStream: true, EndHeaders: true,
						})
						return
					}
				}
			}
		},
	}
	server.StartTLS()
	defer server.Close()
	s := server.Client()
	s.Timeout = 3 * time.Second
	resp, err := s.Post(server.URL, "application/octet-stream", strings.NewReader("replay me"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
}

func TestDNSStatusFields(t *testing.T) {
	entry := xraylog.DNSLog{
		Server: "UDP:192.0.2.53:53", Domain: "Example.test.", Status: xraylog.DNSQueried,
		Result:  []net.IP{net.ParseIP("192.0.2.2"), net.ParseIP("2001:db8::1"), net.ParseIP("::ffff:192.0.2.3")},
		Elapsed: 23125 * time.Nanosecond,
	}
	if got, want := entry.String(), "UDP:192.0.2.53:53 got answer: Example.test. -> [192.0.2.2, 2001:db8::1, 192.0.2.3] 23.125µs"; got != want {
		t.Fatalf("%q != %q", got, want)
	}
	entry.Status, entry.Result, entry.Elapsed, entry.Error = xraylog.DNSCacheHit, nil, 0, dnstypes.ErrEmptyResponse
	if got, want := entry.String(), "UDP:192.0.2.53:53 cache HIT: Example.test. -> [] <app/dns/types: empty response>"; got != want {
		t.Fatalf("%q != %q", got, want)
	}
}
