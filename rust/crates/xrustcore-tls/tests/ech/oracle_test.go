// Run from the repository root with XRUSTCORE_GO_XRAY pointing at the
// reference binary: go test ./rust/crates/xrustcore-tls/tests/ech -v
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	xray "github.com/xtls/xray-core/transport/internet/tls"
)

func TestXrayTickets(t *testing.T) {
	binary := os.Getenv("XRUSTCORE_GO_XRAY")
	if binary == "" {
		t.Skip("requires XRUSTCORE_GO_XRAY")
	}
	material := func() ([]byte, []byte) {
		out := must(exec.Command(binary, "tls", "ech", "--serverName", "public.test").Output())
		lines := strings.Split(string(out), "\n")
		var list, keys []byte
		for i, line := range lines {
			switch strings.TrimSpace(line) {
			case "ECH config list:":
				list = must(base64.StdEncoding.DecodeString(lines[i+1]))
			case "ECH server keys:":
				keys = must(base64.StdEncoding.DecodeString(lines[i+1]))
			}
		}
		if len(list) == 0 || len(keys) == 0 {
			t.Fatal("missing Xray ECH keys")
		}
		return list, keys
	}
	list, keys := material()
	sk := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"inner.test", "other.test", "public.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der := must(x509.CreateCertificate(rand.Reader, leaf, leaf, &sk.PublicKey, sk))
	roots := x509.NewCertPool()
	roots.AddCert(must(x509.ParseCertificate(der)))
	newServer := func(enabled bool) *tls.Config {
		cfg := (&xray.Config{EnableSessionResumption: enabled, EchServerKeys: keys}).GetTLSConfig()
		cfg.GetCertificate = nil
		cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: sk}}
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
		return cfg
	}
	sessions := &cache{ClientSessionCache: tls.NewLRUClientSessionCache(4)}
	client := &tls.Config{
		RootCAs: roots, MinVersion: tls.VersionTLS13, ServerName: "inner.test",
		ClientSessionCache: sessions, NextProtos: []string{"h2"},
		EncryptedClientHelloConfigList: list,
		CurvePreferences:               []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	round := func(server *tls.Config, resumed bool, wantTickets int) error {
		listener := must(net.Listen("tcp", "127.0.0.1:0"))
		defer listener.Close()
		done := make(chan error, 1)
		go func() {
			conn := tls.Server(must(listener.Accept()), server)
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			err := conn.Handshake()
			if err == nil {
				_, err = conn.Write([]byte{1})
			}
			done <- err
		}()
		before := sessions.tickets
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", listener.Addr().String(), client)
		if err != nil {
			<-done
			return err
		}
		defer conn.Close()
		state := conn.ConnectionState()
		must(io.ReadFull(conn, make([]byte, 1)))
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		t.Logf("name=%s ALPN=%s accepted=%v resumed=%v tickets=%d", state.ServerName,
			state.NegotiatedProtocol, state.ECHAccepted, state.DidResume, sessions.tickets-before)
		if state.DidResume != resumed || !state.ECHAccepted || sessions.tickets-before != wantTickets ||
			state.NegotiatedProtocol != client.NextProtos[0] {
			t.Fatal("unexpected session state")
		}
		return nil
	}
	server := newServer(true)
	check := func(server *tls.Config, resumed bool, tickets int) {
		if err := round(server, resumed, tickets); err != nil {
			t.Fatal(err)
		}
	}
	check(server, false, 1)
	client.NextProtos = []string{"http/1.1"}
	check(server, true, 1)
	// Normal caches key by DNS name; explicitly move a session between
	// two SANs to isolate the server's own check from client cache policy.
	session, ok := sessions.Get(client.ServerName)
	if !ok {
		t.Fatal("missing session")
	}
	client.ServerName = "other.test"
	sessions.Put(client.ServerName, session)
	check(server, true, 1)
	sessions.wrongBinder(client.ServerName, session)
	if err := round(server, false, 0); err == nil || !strings.Contains(err.Error(), "error decrypting message") {
		t.Fatalf("expected decrypt_error, got %v", err)
	}
	check(server, false, 1)
	check(newServer(true), false, 1)
	check(newServer(false), false, 0)
	client.ClientSessionCache = nil
	check(server, false, 0)
	client.EncryptedClientHelloConfigList, _ = material()
	for _, retry := range []bool{false, true} {
		server := newServer(true)
		if retry {
			server.EncryptedClientHelloKeys[0].SendAsRetry = true
		}
		err := round(server, false, 0)
		var rejection *tls.ECHRejectionError
		if !errors.As(err, &rejection) || (len(rejection.RetryConfigList) != 0) != retry {
			t.Fatalf("SendAsRetry=%v: %v", retry, err)
		}
	}
}
