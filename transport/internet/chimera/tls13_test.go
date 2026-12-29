package chimera

import (
	"context"
	"io"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestHrayChimeraTLS13OptionalRoundTrip(t *testing.T) {
	port := freeTCPPort(t)
	certPEM, keyPEM := testCertificate(t)
	certificateConfig := &xraytls.Certificate{
		Certificate:    certPEM,
		Key:            keyPEM,
		OneTimeLoading: true,
	}
	accepted := make(chan stat.Connection, 1)
	serverSettings := &internet.MemoryStreamConfig{
		ProtocolName:     protocolName,
		ProtocolSettings: &Config{Host: "localhost", Path: "/api/stream/", Token: "secret-token"},
		SecuritySettings: &xraytls.Config{
			MinVersion:   "1.3",
			MaxVersion:   "1.3",
			NextProtocol: []string{"h2"},
			Certificate:  []*xraytls.Certificate{certificateConfig},
		},
	}
	listener, err := Listen(context.Background(), xnet.LocalHostIP, xnet.Port(port), serverSettings,
		func(_ context.Context, conn stat.Connection) { accepted <- conn })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	clientSettings := &internet.MemoryStreamConfig{
		ProtocolName:     protocolName,
		ProtocolSettings: &Config{Host: "localhost", Path: "/api/stream/", Token: "secret-token"},
		SecuritySettings: &xraytls.Config{
			Fingerprint:  "yandex",
			MinVersion:   "1.3",
			MaxVersion:   "1.3",
			ServerName:   "localhost",
			NextProtocol: []string{"h2"},
			Certificate: []*xraytls.Certificate{{
				Certificate: certPEM,
				Usage:       xraytls.Certificate_AUTHORITY_VERIFY,
			}},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client, err := Dial(ctx, xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(port)), clientSettings)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var server stat.Connection
	select {
	case server = <-accepted:
	case <-ctx.Done():
		t.Fatal("TLS 1.3 server did not accept")
	}
	defer server.Close()
	if _, err := client.Write([]byte("tls13")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Write(buf); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "tls13" {
		t.Fatalf("got %q", got)
	}
}
