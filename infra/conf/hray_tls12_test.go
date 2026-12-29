package conf

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestHrayTLS12Negotiation(t *testing.T) {
	tests := []struct {
		name        string
		strict      bool
		serverMin   uint16
		wantVersion uint16
	}{
		{"default can negotiate 1.3", false, tls.VersionTLS12, tls.VersionTLS13},
		{"strict selects 1.2", true, tls.VersionTLS12, tls.VersionTLS12},
		{"strict rejects a 1.3-only server", true, tls.VersionTLS13, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.NotFoundHandler())
			server.TLS = &tls.Config{MinVersion: tt.serverMin}
			server.StartTLS()
			defer server.Close()

			settings := TLSConfig{Fingerprint: "chrome", ServerName: "127.0.0.1"}
			if tt.strict {
				settings.MinVersion, settings.MaxVersion = "1.2", "1.2"
			}
			built, err := settings.Build()
			if err != nil {
				t.Fatal(err)
			}
			config := built.(*xraytls.Config)
			tlsConfig := config.GetTLSConfig()
			tlsConfig.RootCAs = x509.NewCertPool()
			tlsConfig.RootCAs.AddCert(server.Certificate())

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			raw, err := new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			conn := xraytls.Client(raw, tlsConfig)
			if fp := xraytls.GetFingerprint(config.Fingerprint); fp != nil {
				conn = xraytls.UClient(raw, tlsConfig, fp)
			}
			client := conn.(interface {
				HandshakeContext(context.Context) error
				ConnectionState() tls.ConnectionState
			})
			err = client.HandshakeContext(ctx)
			if tt.wantVersion == 0 {
				if err == nil {
					t.Fatal("strict client unexpectedly connected to a TLS 1.3-only server")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := client.ConnectionState().Version; got != tt.wantVersion {
				t.Fatalf("negotiated 0x%04x; want 0x%04x", got, tt.wantVersion)
			}
		})
	}
}

func TestHrayTLS12XHTTPUsesStandardTLS(t *testing.T) {
	for _, protocol := range []TransportProtocol{"xhttp", "splithttp"} {
		built, err := (&StreamConfig{
			Network:  &protocol,
			Security: "tls",
			TLSSettings: &TLSConfig{MinVersion: "1.2", MaxVersion: "1.2",
				Fingerprint: "yandex", ALPN: &StringList{"h2"}},
		}).Build()
		if err != nil {
			t.Fatal(err)
		}
		settings, err := built.GetEffectiveSecuritySettings()
		if err != nil {
			t.Fatal(err)
		}
		if fp := settings.(*xraytls.Config).Fingerprint; fp != "unsafe" {
			t.Fatalf("%s: strict version bounds require the Go TLS dialer, got %q", protocol, fp)
		}
	}
}

func TestHrayTLS12RejectsHTTP3(t *testing.T) {
	protocol := TransportProtocol("xhttp")
	settings := StreamConfig{
		Network:  &protocol,
		Security: "tls",
		TLSSettings: &TLSConfig{
			MinVersion: "1.2",
			MaxVersion: "1.2",
			ALPN:       &StringList{"h3"},
		},
	}
	if _, err := settings.Build(); err == nil {
		t.Fatal("XHTTP/3 unexpectedly accepted TLS 1.2")
	}
}
