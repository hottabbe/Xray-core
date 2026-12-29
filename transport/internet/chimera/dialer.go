package chimera

import (
	"context"
	gotls "crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"
	"weak"

	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/retry"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	chimerah2 "golang.org/x/net/http2/chimera"
)

type clientKey struct {
	profile weak.Pointer[internet.MemoryStreamConfig]
	dest    string
}

var clientPool sync.Map // clientKey -> *streamPool

func retireClientPool(key clientKey) {
	if old, ok := clientPool.LoadAndDelete(key); ok {
		old.(*streamPool).retire()
	}
}

func strictTLSConfig(streamSettings *internet.MemoryStreamConfig) (*tls.Config, error) {
	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tlsConfig == nil {
		return nil, errors.New("chimera requires TLS security")
	}
	cfg, _ := streamSettings.ProtocolSettings.(*Config)
	if cfg.GetTls13Tunnel() {
		return nil, errors.New("chimera: tls13Tunnel is a listener setting")
	}
	if r := cfg.GetRoute12(); r.GetDirect() == RouteTLS13Full {
		if err := checkTunnelTLS(tlsConfig); err != nil {
			return nil, err
		}
		if err := CheckRoute12Identity(r.Sni, tlsConfig.ServerName, cfg.Host, false, false); err != nil {
			return nil, err
		}
		return tlsConfig, nil
	}
	if tlsConfig.Fingerprint != "yandex" || len(tlsConfig.NextProtocol) != 1 || tlsConfig.NextProtocol[0] != "h2" {
		return nil, errors.New("chimera requires fingerprint yandex and ALPN h2")
	}
	if tlsConfig.MinVersion == "1.2" {
		if tlsConfig.MaxVersion != "1.2" && tlsConfig.MaxVersion != "1.3" {
			return nil, errors.New("chimera requires TLS 1.2 or TLS 1.3")
		}
	} else if tlsConfig.MinVersion != "1.3" || tlsConfig.MaxVersion != "1.3" {
		return nil, errors.New("chimera requires TLS 1.2 or TLS 1.3")
	}
	if tls.GetFingerprint(tlsConfig.Fingerprint) == nil {
		return nil, errors.New("chimera: unknown TLS fingerprint")
	}
	if cfg.GetRoute12() != nil {
		if tlsConfig.MinVersion != "1.2" || tlsConfig.MaxVersion != "1.2" {
			return nil, errors.New("chimera route12 requires TLS 1.2 only")
		}
		r := cfg.Route12
		if r.RequireSameName || r.Direct == route12DirectResumeOnly {
			if err := CheckRoute12Identity(r.Sni, tlsConfig.ServerName, cfg.Host, r.Direct == route12DirectResumeOnly, tlsConfig.EnableSessionResumption); err != nil {
				return nil, err
			}
		}
	}
	return tlsConfig, nil
}

func verifyStrictAuthority(gotlsConfig *gotls.Config, authority string) error {
	if gotlsConfig.InsecureSkipVerify {
		return errors.New("chimera requires standard certificate verification")
	}
	u, err := url.Parse("https://" + authority)
	if err != nil || u.Host != authority || u.User != nil || u.Hostname() == "" {
		return errors.New("chimera: invalid request authority")
	}
	serverName := strings.TrimSuffix(gotlsConfig.ServerName, ".")
	host := strings.TrimSuffix(u.Hostname(), ".")
	if serverName == "" || !strings.EqualFold(host, serverName) {
		return errors.New("chimera: request authority must match the verified TLS name")
	}
	return nil
}

func requestAuthority(dest xnet.Destination, cfg *Config, tlsConfig *tls.Config) string {
	authority := cfg.Host
	if authority == "" && tlsConfig != nil && tlsConfig.ServerName != "" {
		authority = tlsConfig.ServerName
	}
	if authority == "" {
		authority = dest.Address.String()
	}
	if dest.Port != 443 && !authorityHasPort(authority) {
		if strings.Contains(authority, ":") && !strings.HasPrefix(authority, "[") {
			return "[" + authority + "]:" + dest.Port.String()
		}
		return authority + ":" + dest.Port.String()
	}
	return authority
}

func authorityHasPort(authority string) bool {
	_, _, ok := splitAuthority(authority)
	return ok
}

func dialTCP(ctx context.Context, dest xnet.Destination, streamSettings *internet.MemoryStreamConfig) (net.Conn, error) {
	return streamSettings.FinalMask.DialTCP(ctx, dest)
}

func dialStrictTLS(ctx context.Context, dest xnet.Destination, cfg *Config, streamSettings *internet.MemoryStreamConfig,
	tlsConfig *tls.Config, gotlsConfig *gotls.Config, sessions *clientSessions) (net.Conn, error) {
	if cfg.GetRoute12().GetDirect() == route12DirectResumeOnly {
		return sessions.dialResumed(ctx, dest, streamSettings, gotlsConfig, cfg.Route12)
	}
	cache := sessions.standard
	raw, err := dialTCP(ctx, dest, streamSettings)
	if err != nil {
		return nil, err
	}
	if cfg != nil && cfg.Route12 != nil {
		return dialRoute12(ctx, raw, gotlsConfig, cfg.Route12, cache)
	}
	fingerprint := tls.GetFingerprint(tlsConfig.Fingerprint)
	if fingerprint == nil {
		raw.Close()
		return nil, errors.New("chimera: unknown TLS fingerprint")
	}
	client := tls.UClient(raw, gotlsConfig.Clone(), fingerprint).(*tls.UConn)
	// Xray's UClient adapter does not copy SessionTicketsDisabled.
	if cache != nil && !gotlsConfig.SessionTicketsDisabled {
		client.SetSessionCache(cache)
	}
	if err := client.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	state := client.ConnectionState()
	if state.NegotiatedProtocol != "h2" ||
		(state.Version != gotls.VersionTLS12 && state.Version != gotls.VersionTLS13) ||
		(tlsConfig.MaxVersion == "1.2" && state.Version != gotls.VersionTLS12) ||
		(tlsConfig.MinVersion == "1.3" && state.Version != gotls.VersionTLS13) {
		raw.Close()
		return nil, errors.New("chimera requires compatible TLS 1.2/1.3 with HTTP/2, got ",
			gotls.VersionName(state.Version), " alpn ", state.NegotiatedProtocol)
	}
	return client, nil
}

func newTransport(dest xnet.Destination, cfg *Config, profile weak.Pointer[internet.MemoryStreamConfig],
	tlsConfig *tls.Config, gotlsConfig *gotls.Config) *chimerah2.Transport {
	cache := newClientSessions(cfg.Route12, !gotlsConfig.SessionTicketsDisabled)
	return &chimerah2.Transport{
		TLSClientConfig: gotlsConfig,
		DialTLSContext: func(ctx context.Context, network, addr string, cfgTLS *gotls.Config) (net.Conn, error) {
			// Capturing the profile (even via FinalMask's dialer) would keep
			// the pool entry alive across subscription reloads.
			streamSettings := profile.Value()
			if streamSettings == nil {
				return nil, net.ErrClosed
			}
			conn, err := dialStrictTLS(ctx, dest, cfg, streamSettings, tlsConfig, gotlsConfig, cache)
			if err == nil && cfg.TcpNotSentLowat != 0 {
				// Only the shared stream-one socket can queue bulk DATA in
				// front of another POST. Leave bootstrap and breaker alone.
				if tc, ok := conn.(interface{ NetConn() net.Conn }); ok {
					setNotSentLowat(tc.NetConn(), int(cfg.TcpNotSentLowat))
				}
			}
			return conn, err
		},
		MaxHeaderListSize:  uint32(cfg.MaxHeaderBytes),
		IdleConnTimeout:    xnet.ConnIdleTimeout,
		DisableCompression: true,
		Route12:            cfg.Route12 != nil,
	}
}

func getTransport(dest xnet.Destination, cfg *Config, streamSettings *internet.MemoryStreamConfig,
	tlsConfig *tls.Config, authority string) (*streamPool, error) {
	key := clientKey{weak.Make(streamSettings), dest.String()}
	if cached, ok := clientPool.Load(key); ok {
		// The profile is immutable. Recheck the request against the actual
		// verified name without rebuilding the root pool for every stream.
		pool := cached.(*streamPool)
		return pool, verifyStrictAuthority(pool.lanes[0].TLSClientConfig, authority)
	}
	gotlsConfig := tlsConfig.GetTLSConfig(tls.WithDestination(dest))
	if err := verifyStrictAuthority(gotlsConfig, authority); err != nil {
		return nil, err
	}
	built := newStreamPool(cfg.TrafficProfile, newTransport(dest, cfg, key.profile, tlsConfig, gotlsConfig))
	actual, loaded := clientPool.LoadOrStore(key, built)
	if !loaded {
		runtime.AddCleanup(streamSettings, retireClientPool, key)
		// Stop background dials when Xray stops or switches profiles,
		// without waiting for GC. Keep only the weak key in the callback:
		// the owner's context itself references the outbound and profile.
		if owner := streamSettings.FinalMask.OwnerCtx; built.companion && owner != nil {
			context.AfterFunc(owner, func() { retireClientPool(key) })
		}
	}
	return actual.(*streamPool), nil
}

func buildRequest(ctx context.Context, authority string, cfg *Config, body io.Reader) (*http.Request, error) {
	requestURL := url.URL{
		Scheme:   "https",
		Host:     authority,
		Path:     cfg.GetNormalizedPath(),
		RawQuery: cfg.GetNormalizedQuery(),
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL.String(), body)
	if err != nil {
		return nil, err
	}
	req.Host = authority
	applyRequestHeaders(req, cfg)
	return req, nil
}

// Every breaker request still has its own TCP connection and byte budget.
// Only TLS session state can be reused between logical streams. A subscription
// reload creates a new MemoryStreamConfig, even for the same public SNI.
var breakerCaches sync.Map // clientKey -> *clientSessions

func route12BreakerCache(profile *internet.MemoryStreamConfig, dest string, route *Route12) *clientSessions {
	key := clientKey{weak.Make(profile), dest}
	if cache, ok := breakerCaches.Load(key); ok {
		return cache.(*clientSessions)
	}
	cache, loaded := breakerCaches.LoadOrStore(key, newClientSessions(route, true))
	if !loaded {
		// Neither the key nor the cleanup may keep the profile (and its
		// credentials) alive after the owning outbound is discarded.
		runtime.AddCleanup(profile, func(k clientKey) { breakerCaches.Delete(k) }, key)
	}
	return cache.(*clientSessions)
}

func dialBreaker(ctx context.Context, dest xnet.Destination, cfg *Config, authority string,
	streamSettings *internet.MemoryStreamConfig, tlsConfig *tls.Config, gotlsConfig *gotls.Config) (stat.Connection, error) {
	var cache *clientSessions
	if cfg.Route12 != nil && tlsConfig.EnableSessionResumption {
		cache = route12BreakerCache(streamSettings, dest.String(), cfg.Route12)
	} else {
		cache = newClientSessions(nil, tlsConfig.EnableSessionResumption)
	}
	dial := func(dialCtx context.Context) (net.Conn, error) {
		return dialStrictTLS(dialCtx, dest, cfg, streamSettings, tlsConfig, gotlsConfig, cache)
	}
	u := url.URL{
		Scheme:   "https",
		Host:     authority,
		Path:     cfg.GetBreakerPath(),
		RawQuery: cfg.GetNormalizedQuery(),
	}
	breaker := breakerClient{
		cfg:       cfg,
		url:       u,
		authority: authority,
		dial:      dial,
		h2:        &chimerah2.Transport{Route12: cfg.Route12 != nil, MaxHeaderListSize: uint32(cfg.MaxHeaderBytes)},
		maxWindow: breakerWindow,
	}
	errors.LogInfo(ctx, "Chimera 16KB-Breaker is dialing ", authority, cfg.GetBreakerPath())
	return breaker.open(ctx)
}

func Dial(ctx context.Context, dest xnet.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg, ok := streamSettings.ProtocolSettings.(*Config)
	if !ok || cfg == nil {
		return nil, errors.New("chimera: missing protocol settings")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	tlsConfig, err := strictTLSConfig(streamSettings)
	if err != nil {
		return nil, err
	}
	authority := requestAuthority(dest, cfg, tlsConfig)
	if cfg.GetNormalizedMode() == breakerMode {
		gotlsConfig := tlsConfig.GetTLSConfig(tls.WithDestination(dest))
		if err := verifyStrictAuthority(gotlsConfig, authority); err != nil {
			return nil, err
		}
		return dialBreaker(ctx, dest, cfg, authority, streamSettings, tlsConfig, gotlsConfig)
	}
	// Keep the weakly keyed profile available through pooled dials and retries.
	defer runtime.KeepAlive(streamSettings)
	if cfg.OpenTimeoutMs != 0 {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, time.Duration(cfg.OpenTimeoutMs)*time.Millisecond)
		defer stop()
	}
	pool, err := getTransport(dest, cfg, streamSettings, tlsConfig, authority)
	if err != nil {
		return nil, err
	}
	offerCompanion := pool.companion && cfg.Route12.GetDirect() == RouteTLS13Full

	upReader, upWriter := newUploadPipe()
	reqCtx, stopRequest := context.WithCancel(context.WithoutCancel(ctx))
	transport, cancel := pool.reserve(stopRequest)
	abort := func() {
		cancel()
		upReader.Close()
		upWriter.Close()
	}
	req, err := buildRequest(reqCtx, authority, cfg, upReader)
	if err != nil {
		abort()
		return nil, err
	}
	if offerCompanion {
		req.Header.Set(companionHeader, "1")
	}
	// No application bytes can enter the pipe until Dial returns. Allow
	// just one fresh pipe for a request rejected before response headers
	// (REFUSED_STREAM, GOAWAY above the cutoff, an unusable reservation
	// or an unresponsive pooled connection). Never replay VLESS data.
	retried := false
	req.GetBody = func() (io.ReadCloser, error) {
		if retried {
			return nil, errors.New("chimera: HTTP/2 stream retry exhausted")
		}
		retried = true
		upReader.Close()
		upWriter.Close()
		upReader, upWriter = newUploadPipe()
		return upReader, nil
	}
	var remoteAddr, localAddr net.Addr
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			// This transport calls GotConn synchronously on each attempt.
			remoteAddr, localAddr = info.Conn.RemoteAddr(), info.Conn.LocalAddr()
		},
	}))
	// RoundTrip never follows redirects. Only bind cancellation during
	// establishment; the returned stream has its own lifetime.
	stop := context.AfterFunc(ctx, cancel)
	resp, err := transport.RoundTripOpt(req, chimerah2.RoundTripOpt{
		UnsentBodyReuseTimeout: time.Duration(cfg.ReuseTimeoutMs) * time.Millisecond,
	})
	if !stop() || ctx.Err() != nil {
		abort()
		if resp != nil {
			resp.Body.Close()
		}
		if cfg.OpenTimeoutMs != 0 {
			// A stalled open has exhausted its profile budget; don't start
			// another three or five full attempts from VLESS.
			return nil, fmt.Errorf("%w: %w", retry.ErrNoRetry, ctx.Err())
		}
		return nil, ctx.Err()
	}
	if err != nil {
		abort()
		return nil, err
	}
	if resp.ProtoMajor != 2 || resp.StatusCode != http.StatusOK {
		// HTTP/2 can reset just this stream. Draining even a byte can
		// block forever if the peer left the response open.
		abort()
		resp.Body.Close()
		if resp.ProtoMajor != 2 {
			return nil, errors.New("chimera: server did not use HTTP/2")
		}
		return nil, errors.New("chimera: unexpected HTTP status ", resp.StatusCode)
	}
	var companionToken string
	if offerCompanion && resp.Header.Get(companionHeader) == "1" {
		companionToken = cfg.Token
	}
	pool.startCompanion(companionToken)
	errors.LogInfo(ctx, "Chimera is dialing ", authority, cfg.GetNormalizedPath())
	return stat.Connection(&splitConn{
		writer: upWriter,
		reader: resp.Body,
		cancel: cancel,
		remote: remoteAddr,
		local:  localAddr,
	}), nil
}
