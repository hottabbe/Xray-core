package chimera

import (
	"context"
	gotls "crypto/tls"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestHrayChimeraStaticCoverSiteAndRejectedRequests(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<h1>cover</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "404.html"), []byte("<h1>missing</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	port := freeTCPPort(t)
	certPEM, keyPEM := testCertificate(t)
	serverSettings := transportSettings(true, "secret-token", certPEM, keyPEM)
	cfg := serverSettings.ProtocolSettings.(*Config)
	cfg.WebRoot = root
	cfg.NotFoundFile = "404.html"
	cfg.ServerHeader = "nginx"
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
	base := "https://" + listener.Addr().String()
	request := func(method, path, host, token string) (*http.Response, string) {
		req, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			req.Host = host
		} else {
			req.Host = "localhost"
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(body)
	}

	resp, body := request(http.MethodGet, "/", "", "")
	if resp.StatusCode != http.StatusOK || body != "<h1>cover</h1>" || resp.Header.Get("Server") != "nginx" {
		t.Fatalf("cover root status=%d body=%q server=%q", resp.StatusCode, body, resp.Header.Get("Server"))
	}
	if resp.Header.Get("ETag") == "" || resp.Header.Get("Content-Type") != "text/html" {
		t.Fatalf("cover headers = %#v", resp.Header)
	}
	wrongHost, wrongBody := request(http.MethodGet, "/", "unrelated.example", "")
	if wrongHost.StatusCode != http.StatusOK || wrongBody != body || wrongHost.Header.Get("ETag") != resp.Header.Get("ETag") {
		t.Fatalf("wrong Host cover response = %d %q %#v", wrongHost.StatusCode, wrongBody, wrongHost.Header)
	}
	methodResp, methodBody := request(http.MethodPost, "/", "", "")
	if methodResp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(methodBody, "405 Not Allowed") {
		t.Fatalf("POST cover status=%d body=%q", methodResp.StatusCode, methodBody)
	}
	_, missing := request(http.MethodGet, "/no-such-page", "", "")
	if missing != "<h1>missing</h1>" {
		t.Fatalf("site 404 body = %q", missing)
	}
	resp, rejected := request(http.MethodPost, "/api/stream/", "", "wrong-token")
	if resp.StatusCode != http.StatusNotFound || rejected != missing {
		t.Fatalf("rejected stream status=%d body=%q; want site 404 %q", resp.StatusCode, rejected, missing)
	}
	resp, legacy := request(http.MethodGet, "/generate_204", "", "")
	if resp.StatusCode != http.StatusNotFound || legacy != missing {
		t.Fatalf("legacy probe status=%d body=%q", resp.StatusCode, legacy)
	}
	resp, probe := request(http.MethodGet, "/api/stream/probe/64k", "", "")
	if resp.StatusCode != http.StatusNotFound || probe != missing {
		t.Fatalf("unauthorized probe status=%d body=%q", resp.StatusCode, probe)
	}
	resp, _ = request(http.MethodGet, "/api/stream/probe/204", "localhost:443", "secret-token")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("authorized probe status=%d", resp.StatusCode)
	}
	resp, traversal := request(http.MethodGet, "/%2e%2e/%2e%2e/etc/passwd", "", "")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(traversal, "400 Bad Request") {
		t.Fatalf("traversal status=%d body=%q", resp.StatusCode, traversal)
	}
}

func TestHrayChimeraRedirectFallbackHidesCoverSite(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "index.html"), []byte("<h1>cover</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	port := freeTCPPort(t)
	certPEM, keyPEM := testCertificate(t)
	serverSettings := transportSettings(true, "secret-token", certPEM, keyPEM)
	cfg := serverSettings.ProtocolSettings.(*Config)
	cfg.WebRoot = root
	cfg.ServerHeader = "nginx"
	cfg.RedirectUrl = "https://max.ru/"
	listener, err := Listen(context.Background(), xnet.LocalHostIP, xnet.Port(port), serverSettings,
		func(context.Context, stat.Connection) {})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &gotls.Config{InsecureSkipVerify: true},
			ForceAttemptHTTP2: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	base := "https://" + listener.Addr().String()
	request := func(method, path, host, token string) (*http.Response, string) {
		req, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(body)
	}
	wantBody := nginxErrorPage("302 Found")
	checkRedirect := func(resp *http.Response, body, label string) {
		t.Helper()
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "https://max.ru/" ||
			resp.Header.Get("Content-Type") != "text/html" || body != wantBody || resp.Header.Get("Server") != "nginx" {
			t.Fatalf("%s redirect status=%d location=%q type=%q body=%q", label, resp.StatusCode,
				resp.Header.Get("Location"), resp.Header.Get("Content-Type"), body)
		}
	}
	for _, probe := range []struct {
		label, method, path, host, token string
	}{
		{"cover root", http.MethodGet, "/", "localhost", ""},
		{"wrong host", http.MethodGet, "/", "unrelated.example", ""},
		{"robots", http.MethodGet, "/robots.txt", "localhost", ""},
		{"unknown post", http.MethodPost, "/no-such-page", "localhost", ""},
		{"stream wrong token", http.MethodPost, "/api/stream/", "localhost", "wrong"},
		{"stream get", http.MethodGet, "/api/stream/", "localhost", ""},
		{"probe", http.MethodGet, "/api/stream/probe/204", "localhost", ""},
		{"breaker", http.MethodGet, "/api/stream/16kb/?hray16=abc&op=open", "localhost", ""},
	} {
		resp, body := request(probe.method, probe.path, probe.host, probe.token)
		checkRedirect(resp, body, probe.label)
	}
	traceResp, traceBody := request(http.MethodTrace, "/", "localhost", "")
	if traceResp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(traceBody, "405 Not Allowed") {
		t.Fatalf("TRACE with redirect status=%d body=%q", traceResp.StatusCode, traceBody)
	}
	resp, _ := request(http.MethodGet, "/api/stream/probe/204", "localhost", "secret-token")
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("authorized probe status=%d", resp.StatusCode)
	}
	resp, body := request(http.MethodGet, "/%2e%2e/%2e%2e/etc/passwd", "localhost", "")
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, "400 Bad Request") {
		t.Fatalf("traversal with redirect status=%d body=%q", resp.StatusCode, body)
	}
}

func TestHrayChimeraServerALPNIncludesHTTP1Cover(t *testing.T) {
	port := freeTCPPort(t)
	certPEM, keyPEM := testCertificate(t)
	serverSettings := transportSettings(true, "secret-token", certPEM, keyPEM)
	listener, err := Listen(context.Background(), xnet.LocalHostIP, xnet.Port(port), serverSettings,
		func(context.Context, stat.Connection) {})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	for _, tc := range []struct {
		offered []string
		want    string
	}{
		{[]string{"h2", "http/1.1"}, "h2"},
		{[]string{"http/1.1"}, "http/1.1"},
	} {
		conn, err := gotls.Dial("tcp", listener.Addr().String(), &gotls.Config{
			InsecureSkipVerify: true, ServerName: "localhost", NextProtos: tc.offered,
		})
		if err != nil {
			t.Fatal(err)
		}
		state := conn.ConnectionState()
		conn.Close()
		if state.NegotiatedProtocol != tc.want {
			t.Fatalf("ALPN offered %v = %q, want %q", tc.offered, state.NegotiatedProtocol, tc.want)
		}
	}
}
