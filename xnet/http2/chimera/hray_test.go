package http2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	standardh2 "golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func TestHrayChimeraH2LargeDownload(t *testing.T) {
	block := []byte("Chimera test data\n")
	payload := bytes.Repeat(block, (50<<20)/len(block)+1)[:50<<20]
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := len(payload)
		if r.URL.Path == "/10" {
			n = 10 << 20
		}
		_, _ = w.Write(payload[:n])
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	config := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transport := &Transport{TLSClientConfig: config}
	defer transport.CloseIdleConnections()
	for _, trial := range []struct {
		path string
		mib  int
	}{{"/10", 10}, {"/50", 50}} {
		t.Run(trial.path[1:]+"MiB", func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+trial.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			hash := sha256.New()
			length, err := io.Copy(hash, resp.Body)
			n := trial.mib << 20
			expected := sha256.Sum256(payload[:n])
			if err != nil || resp.StatusCode != http.StatusOK || length != int64(n) ||
				!bytes.Equal(hash.Sum(nil), expected[:]) {
				t.Fatalf("status=%d bytes=%d expected=%d error=%v", resp.StatusCode, length, n, err)
			}
		})
	}
}

func TestHrayInitialSettings(t *testing.T) {
	actual, increment := initialFrames(t, func(c net.Conn) error {
		_, err := (&Transport{}).NewClientConn(c)
		return err
	})
	expected := []Setting{
		{SettingHeaderTableSize, 65536},
		{SettingEnablePush, 0},
		{SettingInitialWindowSize, 6291456},
		{SettingMaxHeaderListSize, 262144},
	}
	if !slices.Equal(actual, expected) || increment != 15663105 {
		t.Fatalf("Chimera initial frames = %v, %d; want %v, 15663105", actual, increment, expected)
	}
}

func TestHrayHeaderLimit(t *testing.T) {
	const limit = 1024
	actual, _ := initialFrames(t, func(c net.Conn) error {
		_, err := (&Transport{MaxHeaderListSize: limit}).NewClientConn(c)
		return err
	})
	if !slices.Contains(actual, Setting{SettingMaxHeaderListSize, limit}) {
		t.Fatalf("profile limit missing in SETTINGS: %v", actual)
	}
}

func TestHrayResponseTrailerLimit(t *testing.T) {
	const limit = 256 << 10
	// Each decoded field costs 1024 bytes even when HPACK indexes repeats.
	value := strings.Repeat("x", 1024-32-len("X-Final"))
	c, peer := net.Pipe()
	defer peer.Close()
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	go (&standardh2.Server{}).ServeConn(peer, &standardh2.ServeConnOpts{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Trailer", "X-Final")
			w.(http.Flusher).Flush()
			for range limit / 1024 {
				w.Header().Add("X-Final", value)
			}
			if r.URL.Path == "/over" {
				w.Header().Add("X-Final", "extra")
			}
		}),
	})
	cc, err := (&Transport{MaxHeaderListSize: limit}).NewClientConn(c)
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	for _, path := range []string{"/over", "/exact"} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://entry.test"+path, nil)
		res, err := cc.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		n := len(res.Trailer.Values("X-Final"))
		if path == "/over" {
			var se StreamError
			if !errors.As(err, &se) || se.Cause != errResponseHeaderListSize || n != 0 {
				t.Errorf("oversized trailers: %d fields exposed, error=%v", n, err)
			}
		} else if err != nil || n != limit/1024 {
			t.Fatalf("same connection at limit: got %d fields, error=%v", n, err)
		}
	}
}

func TestHrayPriorityNegotiation(t *testing.T) {
	on := Setting{SettingNoRFC7540Priorities, 1}
	off := Setting{SettingNoRFC7540Priorities, 0}
	for _, tt := range []struct {
		name     string
		settings [][]Setting
		update   bool
		want     error
	}{
		{"repeat", [][]Setting{{on}, {}, {on}}, false, io.EOF},
		{"bad-value", [][]Setting{{{SettingNoRFC7540Priorities, 2}}}, false, ConnectionError(ErrCodeProtocol)},
		{"late", [][]Setting{{}, {on}}, false, ConnectionError(ErrCodeProtocol)},
		{"toggle", [][]Setting{{on}, {off}}, false, ConnectionError(ErrCodeProtocol)},
		{"server-update", [][]Setting{{on}}, true, ConnectionError(ErrCodeProtocol)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var wire bytes.Buffer
			peer := NewFramer(&wire, nil)
			for _, settings := range tt.settings {
				if err := peer.WriteSettings(settings...); err != nil {
					t.Fatal(err)
				}
			}
			if tt.update {
				if err := peer.WritePriorityUpdate(1, "u=1"); err != nil {
					t.Fatal(err)
				}
			}
			bw := bufio.NewWriter(io.Discard)
			cc := &ClientConn{t: &Transport{}, fr: NewFramer(bw, &wire), bw: bw, seenSettingsChan: make(chan struct{})}
			if err := (&clientConnReadLoop{cc: cc}).run(); err != tt.want {
				t.Fatalf("read loop: %v, want %v", err, tt.want)
			}
		})
	}
}

func TestHrayCancelWaitingForSharedDial(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const addr = "entry.test:443"
		call := &dialCall{ctx: t.Context(), done: make(chan struct{})}
		pool := &clientConnPool{dialing: map[string]*dialCall{addr: call}}
		ctx, cancel := context.WithCancel(t.Context())
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr, nil)
		result := make(chan error, 1)
		go func() {
			_, err := pool.GetClientConn(req, addr)
			result <- err
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) || call.ctx.Err() != nil {
				t.Fatalf("waiter=%v owner=%v", err, call.ctx.Err())
			}
		default:
			call.err = io.EOF
			close(call.done)
			t.Fatal("canceled request still waiting for another request's dial")
		}
	})
}

func TestHrayTerminalResponseCredit(t *testing.T) {
	const size = 8192
	for _, mode := range []string{"end-stream", "overlong", "double-close"} {
		t.Run(mode, func(t *testing.T) {
			var wire bytes.Buffer
			bw := bufio.NewWriter(&wire)
			cc := &ClientConn{bw: bw, fr: NewFramer(bw, nil)}
			cs := &clientStream{
				cc: cc, ctx: t.Context(), ID: 1, bytesRemain: -1,
				peerClosed: make(chan struct{}), abort: make(chan struct{}), donec: make(chan struct{}),
			}
			close(cs.donec)
			cc.inflow.init(size)
			cs.inflow.init(size)
			takeInflows(&cc.inflow, &cs.inflow, size)
			cs.bufPipe.setBuffer(bytes.NewBuffer(make([]byte, size)))
			body := transportResponseBody{cs}
			switch mode {
			case "end-stream":
				(&clientConnReadLoop{cc: cc}).endStream(cs)
				if n, err := body.Read(make([]byte, size)); n != size || err != nil {
					t.Fatalf("final read: %d, %v", n, err)
				}
			case "overlong":
				cs.bytesRemain = 7
				if n, err := body.Read(make([]byte, size)); n != 7 || err == nil {
					t.Fatalf("Content-Length mismatch: %d, %v", n, err)
				}
			case "double-close":
				body.Close()
			}
			body.Close()
			fr := NewFramer(nil, &wire)
			f, err := fr.ReadFrame()
			wu, ok := f.(*WindowUpdateFrame)
			if err != nil || !ok || wu.StreamID != 0 || wu.Increment != size || wire.Len() != 0 {
				t.Fatalf("want exactly one connection refund, got %v, %v; %d extra bytes", f, err, wire.Len())
			}
		})
	}
}

func TestHrayChimeraH2Isolation(t *testing.T) {
	actual, increment := initialFrames(t, func(c net.Conn) error {
		_, err := (&standardh2.Transport{}).NewClientConn(c)
		return err
	})
	if slices.Contains(actual, Setting{SettingInitialWindowSize, 6291456}) || increment == 15663105 {
		t.Fatalf("ordinary H2 unexpectedly used the Chimera windows: %v, %d", actual, increment)
	}

	var stock, custom inflow
	stock.init(6 << 20)
	custom.init(6 << 20)
	custom.minRefresh = 2 << 20
	if stock.add(4096) != 4096 || custom.add(4096) != 0 || custom.add((2<<20)-4096) != 2<<20 {
		t.Fatal("custom credit threshold leaked into the default window or failed to refresh")
	}
}

func initialFrames(t *testing.T, connect func(net.Conn) error) ([]Setting, uint32) {
	t.Helper()
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	peer.SetDeadline(time.Now().Add(3 * time.Second))
	errs := make(chan error, 1)
	go func() { errs <- connect(client) }()
	preface := make([]byte, len(clientPreface))
	if _, err := io.ReadFull(peer, preface); err != nil || !slices.Equal(preface, clientPreface) {
		t.Fatalf("preface = %q, err = %v", preface, err)
	}
	fr := NewFramer(nil, peer)
	frame, err := fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	settings, ok := frame.(*SettingsFrame)
	if !ok {
		t.Fatalf("first frame = %T", frame)
	}
	var actual []Setting
	settings.ForeachSetting(func(s Setting) error {
		actual = append(actual, s)
		return nil
	})
	frame, err = fr.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	update, ok := frame.(*WindowUpdateFrame)
	if !ok || update.StreamID != 0 {
		t.Fatalf("initial connection credit = %v", frame)
	}
	if err := <-errs; err != nil {
		t.Fatal(err)
	}
	return actual, update.Increment
}

type capturedH2 struct {
	net.Conn
	mu   sync.Mutex
	data bytes.Buffer
}

func (c *capturedH2) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.data.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestHrayBatchedCreditAndNeverIndexed(t *testing.T) {
	for _, batch := range []bool{false, true} {
		c, peer := net.Pipe()
		wire := &capturedH2{Conn: c}
		defer peer.Close()
		defer c.Close()
		c.SetDeadline(time.Now().Add(8 * time.Second))
		body := bytes.Repeat([]byte{5}, 2<<20)
		go (&standardh2.Server{}).ServeConn(peer, &standardh2.ServeConnOpts{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }),
		})
		cc, err := (&Transport{Route12: batch}).NewClientConn(wire)
		if err != nil {
			t.Fatal(err)
		}
		for range 3 {
			r, _ := http.NewRequestWithContext(t.Context(), "GET", "https://entry.test/data", nil)
			r.Header.Set("Authorization", "Bearer private")
			res, err := cc.RoundTrip(r)
			if err != nil {
				t.Fatal(err)
			}
			n, err := io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if err != nil || n != int64(len(body)) {
				t.Fatalf("read=%d err=%v", n, err)
			}
		}
		cc.Close()
		wire.mu.Lock()
		fr := NewFramer(nil, bytes.NewReader(bytes.Clone(wire.data.Bytes()[len(clientPreface):])))
		wire.mu.Unlock()
		fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
		var wu, headers int
		for {
			frame, err := fr.ReadFrame()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			switch f := frame.(type) {
			case *WindowUpdateFrame:
				wu++
			case *MetaHeadersFrame:
				for _, field := range f.Fields {
					if field.Name == "authorization" {
						if !field.Sensitive || field.Value != "Bearer private" {
							t.Fatal("credential was indexed or lost")
						}
						headers++
					}
				}
			}
		}
		// 3 x 2 MiB fits in the initial 15 MiB connection window and
		// each request is below half of its own 6 MiB stream window.
		if headers != 3 || (batch && wu != 1) || (!batch && wu <= 1) {
			t.Fatalf("batch=%t WU (including initial)=%d auth fields=%d", batch, wu, headers)
		}
	}
}

func TestHrayRoute12PriorityAndContinuation(t *testing.T) {
	const maxFrame = 16384
	block := bytes.Repeat([]byte{0x82}, maxFrame)
	for _, tt := range []struct {
		route, optOut bool
		priority      string
		want          bool
	}{
		{true, false, "u=1, i", true},
		{true, true, "u=1, i", false},
		{true, false, "u=4", false},
		{true, false, "", false},
		{false, false, "u=1, i", false},
	} {
		var wire bytes.Buffer
		bw := bufio.NewWriter(&wire)
		cc := ClientConn{t: &Transport{Route12: tt.route}, bw: bw, fr: NewFramer(bw, nil), peerNoRFC7540Priorities: tt.optOut}
		if err := cc.writeHeaders(1, false, maxFrame, block, tt.priority); err != nil {
			t.Fatal(err)
		}
		fr := NewFramer(nil, &wire)
		fr.SetMaxReadFrameSize(maxFrame)
		frame, err := fr.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		h := frame.(*HeadersFrame)
		if h.HasPriority() != tt.want || h.HeadersEnded() == tt.want {
			t.Fatalf("unexpected HEADERS flags %x for %+v", h.Flags, tt)
		}
		got := bytes.Clone(h.HeaderBlockFragment())
		if !h.HeadersEnded() {
			frame, err := fr.ReadFrame()
			if err != nil {
				t.Fatal(err)
			}
			c := frame.(*ContinuationFrame)
			if !c.HeadersEnded() {
				t.Fatal("missing END_HEADERS")
			}
			got = append(got, c.HeaderBlockFragment()...)
		}
		if wire.Len() != 0 || !bytes.Equal(got, block) {
			t.Fatal("header block changed")
		}
	}
}
