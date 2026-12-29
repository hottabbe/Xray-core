package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestHrayTLSResumptionWithUTLS(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()

	for _, enabled := range []bool{false, true} {
		settings := &Config{ServerName: "127.0.0.1", MinVersion: "1.2", MaxVersion: "1.2", Fingerprint: "chrome", EnableSessionResumption: enabled}
		config := settings.GetTLSConfig()
		config.RootCAs = x509.NewCertPool()
		config.RootCAs.AddCert(server.Certificate())
		resumed := make([]bool, 0, 2)
		for range 2 {
			raw, err := net.Dial("tcp", server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			conn := UClient(raw, config, GetFingerprint("chrome"))
			err = conn.(*UConn).HandshakeContext(ctx)
			cancel()
			if err != nil {
				raw.Close()
				t.Fatal(err)
			}
			resumed = append(resumed, conn.(*UConn).ConnectionState().DidResume)
			conn.Close()
		}
		if resumed[0] || resumed[1] != enabled {
			t.Fatalf("resumption enabled=%v: %v", enabled, resumed)
		}
	}
}
