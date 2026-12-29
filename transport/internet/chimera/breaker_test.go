package chimera

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestHrayBreakerUploadRetryDoesNotWriteTwice(t *testing.T) {
	server, peer := net.Pipe()
	defer server.Close()
	defer peer.Close()
	session := &breakerSession{worker: server}
	read := make(chan string, 1)
	go func() {
		payload := make([]byte, 4)
		_, _ = io.ReadFull(peer, payload)
		read <- string(payload)
	}()
	send := func(seq string) int {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("data"))
		session.serveUpload(w, r, seq)
		return w.Code
	}
	if got := send("1"); got != http.StatusNotFound {
		t.Fatalf("out of order: %d", got)
	}
	if got := send("0"); got != http.StatusNoContent || <-read != "data" {
		t.Fatalf("initial upload: %d", got)
	}
	if got := send("0"); got != http.StatusNoContent || session.nextUp != 1 {
		t.Fatalf("duplicate upload: %d, sequence %d", got, session.nextUp)
	}
}

func TestHrayBreakerDownloadAckKeepsChunksForRetry(t *testing.T) {
	session := &breakerSession{nextDown: 2, changed: make(chan struct{})}
	session.chunks[0].data = []byte("first")
	session.chunks[1].data = []byte("second")
	get := func(seq, ack string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		session.serveDownload(w, r, url.Values{"seq": {seq}, "ack": {ack}})
		return w
	}
	for range 2 {
		if got := get("0", "0"); got.Code != http.StatusOK || got.Body.String() != "first" {
			t.Fatalf("retry received %d %q", got.Code, got.Body)
		}
	}
	if got := get("1", "1"); got.Code != http.StatusOK || got.Body.String() != "second" || session.chunks[0].data != nil {
		t.Fatalf("ack received %d %q", got.Code, got.Body)
	}
	if get("0", "0").Code != http.StatusNotFound || get("12", "2").Code != http.StatusNotFound {
		t.Fatal("out-of-window sequences must return 404")
	}
}

func TestHrayBreakerReadBoundedChunk(t *testing.T) {
	reader, writer := net.Pipe()
	defer reader.Close()
	defer writer.Close()
	go func() {
		_, _ = writer.Write([]byte("abcd"))
	}()
	start := time.Now()
	chunk, err := breakerRead(reader, breakerMaxChunk)
	if err != nil || string(chunk) != "abcd" || time.Since(start) > time.Second {
		t.Fatalf("partial batch: %q, %v", chunk, err)
	}
}

func TestHrayBreakerListenerShutdown(t *testing.T) {
	cert, key := testCertificate(t)
	accepted := make(chan stat.Connection, 1)
	l, err := Listen(t.Context(), xnet.LocalHostIP, xnet.Port(freeTCPPort(t)),
		transportSettings(true, "", cert, key), func(_ context.Context, c stat.Connection) { accepted <- c })
	if err != nil {
		t.Fatal(err)
	}
	h := l.(*Listener).server.Handler.(*requestHandler)
	s := h.getBreaker("test", true, &net.TCPAddr{})
	defer h.closeBreaker("test", s)
	c := <-accepted
	defer c.Close()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.done:
	default:
		t.Error("listener close left the session running until idle expiry")
	}
	if late := h.getBreaker("late", true, &net.TCPAddr{}); late != nil {
		h.closeBreaker("late", late)
		t.Error("accepted a session after listener shutdown")
	}
}

func TestHrayChimeraBreakerRoundTrip(t *testing.T) {
	port := freeTCPPort(t)
	accepted := make(chan stat.Connection, 1)
	certPEM, keyPEM := testCertificate(t)
	serverSettings := transportSettings(true, "secret-token", certPEM, keyPEM)
	listener, err := Listen(context.Background(), xnet.LocalHostIP, xnet.Port(port), serverSettings,
		func(_ context.Context, conn stat.Connection) { accepted <- conn })
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	clientSettings := transportSettings(false, "secret-token", certPEM, keyPEM)
	clientSettings.ProtocolSettings.(*Config).Mode = "chimera-16kb"
	client, err := Dial(ctx, xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(port)), clientSettings)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	var server stat.Connection
	select {
	case server = <-accepted:
	case <-ctx.Done():
		t.Fatal("server did not accept breaker stream")
	}
	defer server.Close()

	payload := bytes.Repeat([]byte("Hray-Chimera-16KB-Breaker/"), 4096)
	errCh := make(chan error, 1)
	go func() {
		got := make([]byte, len(payload))
		_, err := io.ReadFull(server, got)
		if err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(got, payload) {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		_, err = server.Write(payload)
		errCh <- err
	}()
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("breaker round trip payload mismatch")
	}
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func TestHrayChimeraProbeEndpointsAndBreakerPathShareListener(t *testing.T) {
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
	base := "https://" + listener.Addr().String()
	do := func(method, path string, authorized bool) (*http.Response, []byte) {
		req, err := http.NewRequest(method, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "localhost"
		if authorized {
			req.Header.Set("Authorization", "Bearer secret-token")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, body
	}
	resp, _ := do(http.MethodGet, "/api/stream/probe/204", false)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unauthorized probe status = %d", resp.StatusCode)
	}
	resp, _ = do(http.MethodGet, "/generate_204", true)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("legacy public probe status = %d", resp.StatusCode)
	}
	resp, _ = do(http.MethodGet, "/api/stream/probe/204", true)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("probe 204 status = %d", resp.StatusCode)
	}
	resp, body := do(http.MethodGet, "/api/stream/probe/64k", true)
	if resp.StatusCode != http.StatusOK || len(body) != 64*1024 || resp.ContentLength != 64*1024 {
		t.Fatalf("probe 64k status=%d len=%d contentLength=%d", resp.StatusCode, len(body), resp.ContentLength)
	}
	resp, _ = do(http.MethodPost, "/api/stream/16kb/", true)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("breaker path without session status = %d", resp.StatusCode)
	}
}
