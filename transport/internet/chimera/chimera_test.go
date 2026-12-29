package chimera

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

func testCertificate(t *testing.T) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              []string{"localhost"},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func transportSettings(server bool, token string, certPEM, keyPEM []byte) *internet.MemoryStreamConfig {
	tlsConfig := &xraytls.Config{
		ServerName:   "localhost",
		NextProtocol: []string{"h2"},
	}
	if server {
		tlsConfig.MinVersion = "1.2"
		tlsConfig.MaxVersion = "1.2"
		// In-memory fixture: do not start Xray's certificate reload goroutine.
		tlsConfig.Certificate = []*xraytls.Certificate{{Certificate: certPEM, Key: keyPEM, OneTimeLoading: true}}
	} else {
		tlsConfig.Fingerprint = "yandex"
		tlsConfig.MinVersion = "1.2"
		tlsConfig.MaxVersion = "1.2"
		tlsConfig.Certificate = []*xraytls.Certificate{{
			Certificate: certPEM,
			Usage:       xraytls.Certificate_AUTHORITY_VERIFY,
		}}
	}
	return &internet.MemoryStreamConfig{
		ProtocolName:     protocolName,
		ProtocolSettings: &Config{Host: "localhost", Path: "/api/stream/", Token: token},
		SecuritySettings: tlsConfig,
	}
}

func TestHrayChimeraRoundTrip(t *testing.T) {
	port := freeTCPPort(t)
	accepted := make(chan stat.Connection, 1)
	certPEM, keyPEM := testCertificate(t)
	serverSettings := transportSettings(true, "secret-token", certPEM, keyPEM)
	serverSettings.ProtocolSettings.(*Config).RedirectUrl = "https://max.ru/"
	listener, err := Listen(context.Background(), xnet.LocalHostIP, xnet.Port(port), serverSettings,
		func(_ context.Context, conn stat.Connection) { accepted <- conn })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	clientSettings := transportSettings(false, "secret-token", certPEM, keyPEM)
	client, err := Dial(ctx, xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(port)), clientSettings)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var server stat.Connection
	select {
	case server = <-accepted:
	case <-ctx.Done():
		t.Fatal("server did not accept Chimera stream")
	}
	defer server.Close()

	payload := bytes.Repeat([]byte("Hray-Chimera-payload/"), 4096)
	readDone := make(chan error, 1)
	go func() {
		got := make([]byte, len(payload))
		_, err := io.ReadFull(server, got)
		if err == nil && !bytes.Equal(got, payload) {
			err = io.ErrUnexpectedEOF
		}
		if err == nil {
			_, err = server.Write([]byte("ack"))
		}
		readDone <- err
	}()
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	ack := make([]byte, 3)
	if _, err := io.ReadFull(client, ack); err != nil {
		t.Fatal(err)
	}
	if string(ack) != "ack" {
		t.Fatalf("ack = %q", ack)
	}
	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
}

func TestHrayChimeraRejectsNonStrictTLS(t *testing.T) {
	certPEM, keyPEM := testCertificate(t)
	settings := transportSettings(false, "", certPEM, keyPEM)
	settings.SecuritySettings.(*xraytls.Config).Fingerprint = "chrome"
	_, err := Dial(context.Background(), xnet.TCPDestination(xnet.LocalHostIP, 443), settings)
	if err == nil || !strings.Contains(err.Error(), "fingerprint yandex") {
		t.Fatalf("Dial error = %v", err)
	}
}

func TestHrayChimeraUnknownAndUnauthorizedPathsLookIdentical(t *testing.T) {
	port := freeTCPPort(t)
	certPEM, keyPEM := testCertificate(t)
	serverSettings := transportSettings(true, "secret-token", certPEM, keyPEM)
	listener, err := Listen(context.Background(), xnet.LocalHostIP, xnet.Port(port), serverSettings,
		func(context.Context, stat.Connection) {})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &gotls.Config{InsecureSkipVerify: true},
		ForceAttemptHTTP2: true,
	}}
	base := "https://" + listener.Addr().String() + "/"
	send := func(path, method, token string) (int, string, http.Header) {
		req, err := http.NewRequest(method, base+strings.TrimPrefix(path, "/"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), resp.Header
	}
	status, body, _ := send("api/stream/", http.MethodPost, "wrong")
	if status != http.StatusNotFound || !strings.Contains(body, "404") {
		t.Fatalf("unauthorized response = %d %q", status, body)
	}
	status2, body2, _ := send("missing", http.MethodGet, "")
	if status2 != status || body2 != body {
		t.Fatalf("unknown path differs: %d %q vs %d %q", status2, body2, status, body)
	}
	status3, body3, _ := send("api/stream/", http.MethodGet, "secret-token")
	if status3 != status || body3 != body {
		t.Fatalf("GET differs: %d %q vs %d %q", status3, body3, status, body)
	}
}
