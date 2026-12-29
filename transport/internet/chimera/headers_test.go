package chimera

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
)

func TestHrayChimeraBrowserHeadersAndAuthority(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://relay.example:8443/api/stream/", nil)
	req.Host = "relay.example:8443"
	cfg := &Config{Token: "secret"}
	applyRequestHeaders(req, cfg)
	if got := req.Header.Get("User-Agent"); !strings.Contains(got, "YaBrowser/26.12.1.118.00") || !strings.Contains(got, "Mobile Safari") {
		t.Fatalf("User-Agent = %q", got)
	}
	if req.Header.Get("Sec-CH-UA-Mobile") != "?1" || req.Header.Get("Sec-CH-UA-Platform") != `"Android"` ||
		!strings.Contains(req.Header.Get("Accept-Encoding"), "sdch") {
		t.Fatalf("browser headers = %#v", req.Header)
	}
	if req.Header.Get("Origin") != "https://relay.example:8443" ||
		req.Header.Get("Referer") != "https://relay.example:8443/" ||
		req.Header.Get("Authorization") != "Bearer secret" {
		t.Fatalf("origin/referer/auth = %#v", req.Header)
	}
	custom := httptest.NewRequest(http.MethodGet, "https://relay.example/", nil)
	custom.Host = "relay.example"
	applyRequestHeaders(custom, &Config{Headers: map[string]string{
		"User-Agent": "custom-agent", "Origin": "https://example.org", "Accept-Language": "en-US",
	}})
	if custom.Header.Get("User-Agent") != "custom-agent" || custom.Header.Get("Origin") != "https://example.org" ||
		custom.Header.Get("Accept-Language") != "en-US" || custom.Header.Get("Sec-CH-UA") != "" {
		t.Fatalf("custom headers overridden: %#v", custom.Header)
	}

	dest := xnet.TCPDestination(xnet.LocalHostIP, 8443)
	if got := requestAuthority(dest, &Config{Host: "relay.example"}, nil); got != "relay.example:8443" {
		t.Fatalf("authority = %q", got)
	}
	if got := requestAuthority(dest, &Config{Host: "relay.example:9443"}, nil); got != "relay.example:9443" {
		t.Fatalf("explicit authority port = %q", got)
	}
	dest443 := xnet.TCPDestination(xnet.LocalHostIP, 443)
	if got := requestAuthority(dest443, &Config{Host: "relay.example"}, nil); got != "relay.example" {
		t.Fatalf("443 authority = %q", got)
	}
	if !validHTTPHost("relay.example:8443", "relay.example") || !validHTTPHost("Relay.Example", "relay.example") ||
		validHTTPHost("other.example", "relay.example") {
		t.Fatal("validHTTPHost mismatch")
	}
}

func TestHrayHeaderProfile(t *testing.T) {
	for _, h := range []map[string]string{
		{"X Name": "v"}, {"X-Foo": "v\x7f"}, {"X-Foo": " a"}, {"X-Foo": "v\t"},
		{"Proxy-Connection": "close"}, {"Keep-Alive": "timeout=3"}, {"Te": "gzip"},
		{"Authorization": "a", "authorization": "b"}, {"Priority": "u=1", "priority": "u=5"},
	} {
		if err := (&Config{Headers: h}).Validate(); err == nil {
			t.Errorf("accepted invalid or ambiguous fields: %v", h)
		}
	}
	cfg := &Config{Headers: map[string]string{
		"sec-ch-ua": "custom", "Sec-CH-UA-Mobile": "?0", "SEC-CH-UA-Platform": `"configured"`,
		"TE": "trailers", "priority": "u=5",
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "https://entry.test/", nil)
	applyRequestHeaders(r, cfg)
	for k, want := range cfg.Headers {
		if got := r.Header.Get(k); got != want {
			t.Errorf("%s=%q want %q", k, got, want)
		}
	}
}
