package chimera

import (
	"context"
	"crypto/subtle"
	gotls "crypto/tls"
	stderrors "errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	xctx "github.com/xtls/xray-core/common/ctx"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	http_proto "github.com/xtls/xray-core/common/protocol/http"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type requestHandler struct {
	ctx            context.Context
	config         *Config
	path           string
	breakerPath    string
	addConn        internet.ConnHandler
	socketSettings *internet.SocketConfig
	sessionMu      sync.Mutex
	closing        bool
	breakers       map[string]*breakerSession
}

func (h *requestHandler) validHost(requestHost string) bool {
	return validHTTPHost(requestHost, h.config.Host)
}

func (h *requestHandler) authorized(request *http.Request) bool {
	if h.config.Token == "" {
		return true
	}
	values := request.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	expected := "Bearer " + h.config.Token
	return subtle.ConstantTimeCompare([]byte(values[0]), []byte(expected)) == 1
}

// serveRedirect sends the configured cover-site redirect. The body and headers
// mirror Nginx's `return 302 <url>` page and are identical for every fallback
// path and method.
func (h *requestHandler) serveRedirect(w http.ResponseWriter, r *http.Request) {
	body := nginxErrorPage("302 Found")
	w.Header().Set("Location", h.config.GetRedirectUrl())
	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusFound)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}

// coverFallback returns the configured redirect when present, otherwise the
// cover site for normal paths or its not-found response for unknown ones.
func (h *requestHandler) coverFallback(w http.ResponseWriter, r *http.Request) {
	if h.config.GetRedirectUrl() != "" {
		h.serveRedirect(w, r)
		return
	}
	if h.serveStaticSite(w, r) {
		return
	}
	h.reject(w, r)
}

// unreachable returns exactly the same response as the web server for unknown paths:
// a probe cannot distinguish a relay endpoint from missing content.
func (h *requestHandler) reject(w http.ResponseWriter, r *http.Request) {
	if h.config.GetRedirectUrl() != "" {
		h.serveRedirect(w, r)
		return
	}
	if h.config.GetWebRoot() != "" {
		h.serveStaticNotFound(w, r)
		return
	}
	http.NotFound(w, r)
}

func (h *requestHandler) serveProbeEndpoint(writer http.ResponseWriter, request *http.Request) bool {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		return false
	}
	if !h.validHost(request.Host) || !h.authorized(request) {
		return false
	}
	switch request.URL.Path {
	case h.config.GetProbe204Path():
		writer.Header().Set("Cache-Control", "no-store")
		writer.WriteHeader(http.StatusNoContent)
		return true
	case h.config.GetProbe64KPath():
		const size = 64 * 1024
		data := make([]byte, size)
		for i := range data {
			data[i] = byte((i*31 + 17) % 251)
		}
		writer.Header().Set("Content-Type", "application/octet-stream")
		writer.Header().Set("Content-Length", strconv.Itoa(size))
		writer.Header().Set("Cache-Control", "no-store")
		writer.WriteHeader(http.StatusOK)
		if request.Method != http.MethodHead {
			_, _ = writer.Write(data)
		}
		return true
	}
	return false
}

func (h *requestHandler) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	if h.config.GetServerHeader() != "" {
		writer.Header().Set("Server", h.config.GetServerHeader())
	}
	if request.Method == http.MethodTrace {
		h.serveNginxError(writer, request, http.StatusMethodNotAllowed, "405 Not Allowed")
		return
	}
	if invalidRequestPath(request.URL.Path) {
		h.serveNginxError(writer, request, http.StatusBadRequest, "400 Bad Request")
		return
	}
	if h.serveProbeEndpoint(writer, request) {
		return
	}
	if request.URL.Path == h.breakerPath && request.URL.Query().Get("hray16") != "" {
		if request.ProtoMajor != 2 || !h.validHost(request.Host) || !h.authorized(request) {
			h.reject(writer, request)
			return
		}
		h.serveBreaker(writer, request)
		return
	}
	if request.ProtoMajor != 2 || request.Method != http.MethodPost || request.URL.Path != h.path {
		h.coverFallback(writer, request)
		return
	}
	if !h.validHost(request.Host) || !h.authorized(request) {
		h.reject(writer, request)
		return
	}

	if h.config.Tls13Tunnel && request.Header.Get(companionHeader) == "1" {
		writer.Header().Set(companionHeader, "1")
	}
	writer.Header().Set("Content-Type", "application/octet-stream")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusOK)
	controller := http.NewResponseController(writer)
	if err := controller.Flush(); err != nil {
		return
	}
	flusher, _ := writer.(http.Flusher)

	remoteAddr, err := net.ResolveTCPAddr("tcp", request.RemoteAddr)
	if err != nil {
		remoteAddr = &net.TCPAddr{}
	}
	var remote net.Addr = remoteAddr
	if h.socketSettings != nil {
		remote = http_proto.ApplyTrustedXForwardedFor(request.Header, h.socketSettings.TrustedXForwardedFor, remote)
	}
	var local net.Addr
	if addr, ok := request.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		local = addr
	}

	response := newResponseConn(writer, flusher)
	conn := &splitConn{
		controller: controller,
		writer:     response,
		reader:     request.Body,
		remote:     remote,
		local:      local,
	}
	connCtx, cancel := xctx.ContextWithParents(h.ctx, request.Context())
	defer cancel()
	h.addConn(connCtx, stat.Connection(conn))

	select {
	case <-connCtx.Done():
	case <-response.done:
	}
	conn.Close()
}

const (
	downlinkBatchSize  = (16 << 10) - 9
	downlinkBatchDelay = time.Millisecond
)

type responseConn struct {
	mu         sync.Mutex
	writer     http.ResponseWriter
	flusher    http.Flusher
	done       chan struct{}
	closed     bool
	batch      []byte
	batchTimer *time.Timer
	batchErr   error
}

func newResponseConn(writer http.ResponseWriter, flusher http.Flusher) *responseConn {
	return &responseConn{writer: writer, flusher: flusher, done: make(chan struct{})}
}

// A failed timer flush must also wake ServeHTTP, even if the application
// never writes again. Keep the error for the next Write and Close.
func (c *responseConn) sendLocked(chunk []byte) (int, error) {
	n, err := c.writer.Write(chunk)
	if err == nil && n != len(chunk) {
		err = io.ErrShortWrite
	}
	if err == nil {
		if f, ok := c.writer.(interface{ FlushError() error }); ok {
			err = f.FlushError()
		} else if c.flusher != nil {
			c.flusher.Flush()
		}
	}
	if err != nil {
		c.batchErr = err
		c.closed = true
		close(c.done)
	}
	return n, err
}

func (c *responseConn) flushLocked() (int, error) {
	if c.batchTimer != nil {
		c.batchTimer.Stop()
		c.batchTimer = nil
	}
	chunk := c.batch
	c.batch = c.batch[:0]
	return c.sendLocked(chunk)
}

func (c *responseConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.batchErr != nil {
		return 0, c.batchErr
	}
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Small standalone writes are interactive or control traffic: forward
	// them immediately. Once a bulk write starts, keep batching until the
	// chunk fills or the short timer expires.
	if len(c.batch) == 0 && len(p) < 4096 {
		return c.sendLocked(p)
	}
	accepted := 0
	for len(p) > 0 {
		pending := len(c.batch)
		if pending == 0 && len(p) >= downlinkBatchSize {
			// A synchronous Write can borrow whole blocks from the caller.
			n, err := c.sendLocked(p[:downlinkBatchSize])
			accepted += n
			if err != nil {
				return accepted, err
			}
			p = p[n:]
			continue
		}
		if c.batch == nil {
			c.batch = make([]byte, 0, downlinkBatchSize)
		}
		space := min(downlinkBatchSize-pending, len(p))
		c.batch = append(c.batch, p[:space]...)
		p = p[space:]
		if len(c.batch) == downlinkBatchSize {
			if n, err := c.flushLocked(); err != nil {
				return accepted + max(0, n-pending), err
			}
		}
		accepted += space
	}
	if len(c.batch) != 0 && c.batchTimer == nil {
		var timer *time.Timer
		timer = time.AfterFunc(downlinkBatchDelay, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			// Stop does not join a callback already waiting for c.mu.
			// Never flush a subsequent batch or drop its timer.
			if c.batchTimer == timer {
				_, _ = c.flushLocked()
			}
		})
		c.batchTimer = timer
	}
	return accepted, nil
}

func (c *responseConn) Close() error {
	// A synchronous Write or timer flush can hold mu while HTTP/2 waits
	// for credit. Give the last batch a chance to drain, then interrupt
	// only this stream. No watchdog is needed for an empty, idle writer.
	locked := c.mu.TryLock()
	if !locked || len(c.batch) != 0 {
		done := make(chan struct{})
		timer := time.AfterFunc(250*time.Millisecond, func() {
			_ = http.NewResponseController(c.writer).SetWriteDeadline(time.Now())
			close(done)
		})
		defer func() {
			// ServeHTTP may recycle the writer as soon as Close returns.
			if !timer.Stop() {
				<-done
			}
		}()
		if !locked {
			c.mu.Lock()
		}
	}
	defer c.mu.Unlock()
	if !c.closed && len(c.batch) > 0 {
		_, _ = c.flushLocked()
	}
	if !c.closed {
		c.closed = true
		close(c.done)
	}
	return c.batchErr
}

type Listener struct {
	server  *http.Server
	ln      net.Listener
	handler *requestHandler
}

func Listen(ctx context.Context, address xnet.Address, port xnet.Port,
	streamSettings *internet.MemoryStreamConfig, addConn internet.ConnHandler) (internet.Listener, error) {
	cfg, ok := streamSettings.ProtocolSettings.(*Config)
	if !ok || cfg == nil {
		return nil, errors.New("chimera: missing protocol settings")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if reality.ConfigFromStreamSettings(streamSettings) != nil {
		return nil, errors.New("chimera: REALITY is not supported; use security tls or none")
	}
	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	if cfg.Tls13Tunnel {
		if err := checkTunnelTLS(tlsConfig); err != nil {
			return nil, err
		}
		if len(tlsConfig.Certificate) == 0 {
			return nil, errors.New("chimera: tls13Tunnel listener requires a certificate")
		}
	} else if cfg.Route12.GetDirect() == RouteTLS13Full {
		return nil, errors.New("chimera: tls13-full is a client route, use tls13Tunnel on the listener")
	}
	if streamSettings.SocketSettings == nil {
		streamSettings.SocketSettings = &internet.SocketConfig{}
	}

	var addr net.Addr
	if port == xnet.Port(0) {
		addr = &net.UnixAddr{Name: address.Domain(), Net: "unix"}
	} else {
		addr = &net.TCPAddr{IP: address.IP(), Port: int(port)}
	}
	var ln net.Listener
	var err error
	ln, err = streamSettings.FinalMask.ListenTCP(ctx, addr)
	if err != nil {
		return nil, errors.New("failed to listen ", addr.Network(), " for Chimera on ", address, ":", port).Base(err)
	}
	if cfg.Tls13Tunnel {
		ln = newTunnelListener(ln, tlsConfig.GetTLSConfig().Clone(), cfg.Host, cfg.Token)
	} else if tlsConfig != nil {
		if gotlsConfig := tlsConfig.GetTLSConfig(); gotlsConfig != nil {
			serverTLS := gotlsConfig.Clone()
			hasH2, hasHTTP1 := false, false
			for _, protocol := range serverTLS.NextProtos {
				switch protocol {
				case "h2":
					hasH2 = true
				case "http/1.1":
					hasHTTP1 = true
				}
			}
			if len(serverTLS.NextProtos) == 0 || (hasH2 && !hasHTTP1) {
				serverTLS.NextProtos = []string{"h2", "http/1.1"}
			}
			ln = gotls.NewListener(ln, serverTLS)
		}
	}

	handler := &requestHandler{
		ctx:            ctx,
		config:         cfg,
		path:           cfg.GetNormalizedPath(),
		breakerPath:    cfg.GetBreakerPath(),
		addConn:        addConn,
		socketSettings: streamSettings.SocketSettings,
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(!cfg.Tls13Tunnel)
	protocols.SetHTTP2(!cfg.Tls13Tunnel)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 4 * time.Second,
		MaxHeaderBytes:    cfg.GetNormalizedMaxHeaderBytes(),
		Protocols:         protocols,
		// With Go's default 1 MiB for both windows a single paused
		// upload consumes all connection credit, stalling other streams.
		HTTP2: &http.HTTP2Config{
			MaxReceiveBufferPerStream:     1 << 20,
			MaxReceiveBufferPerConnection: 2 << 20,
		},
	}
	listener := &Listener{server: server, ln: ln, handler: handler}
	go func() {
		if err := server.Serve(ln); err != nil && !stderrors.Is(err, http.ErrServerClosed) {
			errors.LogErrorInner(ctx, err, "failed to serve Chimera")
		}
	}()
	return listener, nil
}

func (l *Listener) Addr() net.Addr {
	return l.ln.Addr()
}

func (l *Listener) Close() error {
	// Breaker sessions outlive their individual HTTP requests. Stop the
	// producers and pending downloads even if no client sends op=close.
	l.handler.stopBreakers()
	err := l.server.Close()
	if err != nil && !stderrors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
