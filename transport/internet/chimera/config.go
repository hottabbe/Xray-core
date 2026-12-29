package chimera

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/net/http/httpguts"
)

const (
	protocolName = "chimera"
	breakerMode  = "chimera-16kb"
)

// Config is the standalone wire configuration of the Chimera HTTPS transport.
// It deliberately shares no XHTTP settings: one request carries one full-duplex
// tunnel stream inside a regular HTTPS/HTTP/2 POST exchange.
func (c *Config) GetNormalizedPath() string {
	path := c.rawPath()
	if path == "" || path[0] != '/' {
		path = "/" + path
	}
	return path
}

func (c *Config) rawPath() string {
	path, _, _ := strings.Cut(c.GetPath(), "?")
	return path
}

func (c *Config) GetNormalizedQuery() string {
	_, query, found := strings.Cut(c.GetPath(), "?")
	if !found {
		return ""
	}
	return query
}

func (c *Config) GetBreakerPath() string {
	base := strings.TrimSuffix(c.GetNormalizedPath(), "/")
	return base + "/16kb/"
}

func (c *Config) GetProbe204Path() string {
	base := strings.TrimSuffix(c.GetNormalizedPath(), "/")
	return base + "/probe/204"
}

func (c *Config) GetProbe64KPath() string {
	base := strings.TrimSuffix(c.GetNormalizedPath(), "/")
	return base + "/probe/64k"
}

func (c *Config) GetNormalizedIndexFile() string {
	if c.GetIndexFile() == "" {
		return "index.html"
	}
	return c.GetIndexFile()
}

func (c *Config) GetNormalizedNotFoundFile() string {
	if c.GetNotFoundFile() == "" {
		return "404.html"
	}
	return c.GetNotFoundFile()
}

func (c *Config) GetNormalizedMode() string {
	mode := c.GetMode()
	if mode == "" {
		return "stream-one"
	}
	return mode
}

func (c *Config) GetNormalizedMaxHeaderBytes() int {
	if c.GetMaxHeaderBytes() <= 0 {
		return 8192
	}
	return int(c.GetMaxHeaderBytes())
}

// RequestHeaders returns a fresh copy of configured client headers. The core
// adds browser-like defaults afterwards; callers can still override them.
func (c *Config) RequestHeaders() http.Header {
	header := make(http.Header, len(c.GetHeaders()))
	for key, value := range c.GetHeaders() {
		header.Set(key, value)
	}
	return header
}

func (c *Config) Validate() error {
	if c == nil {
		return errors.New("chimera: nil config")
	}
	if path := c.GetPath(); len(path) > 2048 || strings.ContainsAny(path, "\r\n\x00") {
		return errors.New("chimera: invalid path")
	}
	switch c.Mode {
	case "", "stream-one", breakerMode:
	default:
		return errors.New("chimera: unsupported mode")
	}
	switch c.TrafficProfile {
	case "", "standard", trafficMaxChat, trafficMaxFeed:
	default:
		return errors.New("chimera: unsupported trafficProfile")
	}
	if c.Tls13Tunnel {
		if c.Route12 != nil || c.Token == "" || validateRoute12SNI(c.Host) != nil {
			return errors.New("chimera: tls13Tunnel listener requires a DNS host, token and no client route12")
		}
	}
	if c.Route12.GetDirect() == RouteTLS13Full && c.Token == "" {
		return errors.New("chimera: tls13-full requires a token")
	}
	if root := c.GetWebRoot(); len(root) > 4096 || strings.ContainsAny(root, "\x00\r\n") {
		return errors.New("chimera: invalid webRoot")
	}
	for name, value := range map[string]string{
		"indexFile":    c.GetIndexFile(),
		"notFoundFile": c.GetNotFoundFile(),
	} {
		if value == "" {
			continue
		}
		if len(value) > 255 || strings.ContainsAny(value, "/\\\x00\r\n") || value == "." || value == ".." {
			return errors.New("chimera: invalid ", name)
		}
	}
	if header := c.GetServerHeader(); len(header) > 128 || strings.ContainsAny(header, "\r\n\x00") {
		return errors.New("chimera: invalid serverHeader")
	}
	if redirect := c.GetRedirectUrl(); redirect != "" {
		parsed, err := url.Parse(redirect)
		if len(redirect) > 2048 || strings.ContainsAny(redirect, "\x00\r\n\t") || err != nil ||
			!parsed.IsAbs() || (strings.ToLower(parsed.Scheme) != "http" && strings.ToLower(parsed.Scheme) != "https") ||
			parsed.Host == "" || parsed.User != nil {
			return errors.New("chimera: invalid redirectUrl")
		}
	}
	if c.MaxHeaderBytes < 0 || c.MaxHeaderBytes > 1<<20 {
		return errors.New("chimera: maxHeaderBytes must be between 0 and 1048576")
	}
	if ms := c.OpenTimeoutMs; ms != 0 && (ms < 1000 || ms > 120000) {
		return errors.New("chimera: openTimeoutMs must be 0 or 1000..120000")
	}
	if ms := c.ReuseTimeoutMs; ms != 0 && (ms < 500 || ms > 60000 || (c.OpenTimeoutMs != 0 && ms >= c.OpenTimeoutMs)) {
		return errors.New("chimera: reuseTimeoutMs must be 0 or 500..60000 and less than a configured openTimeoutMs")
	}
	if n := c.TcpNotSentLowat; n != 0 && (n < 4096 || n > 262144) {
		return errors.New("chimera: tcpNotSentLowat must be 0 or 4096..262144")
	}
	if token := c.Token; token != "" && !validBearerToken(token) {
		return errors.New("chimera: invalid bearer token")
	}
	seen := make(map[string]bool, len(c.Headers))
	for key, value := range c.Headers {
		if !httpguts.ValidHeaderFieldName(key) || !httpguts.ValidHeaderFieldValue(value) ||
			strings.Trim(value, " \t") != value {
			return errors.New("chimera: invalid header")
		}
		name := strings.ToLower(key)
		if seen[name] {
			return errors.New("chimera: duplicate header ", name)
		}
		seen[name] = true
		switch name {
		case "host", "connection", "proxy-connection", "keep-alive", "transfer-encoding", "upgrade", "content-length":
			return errors.New("chimera: header ", key, " is managed by the transport")
		case "te":
			if !strings.EqualFold(value, "trailers") {
				return errors.New("chimera: HTTP/2 only permits TE: trailers")
			}
		case "authorization":
			if c.Token != "" {
				return errors.New("chimera: configure either token or an Authorization header, not both")
			}
		}
	}
	if err := validateRoute12(c.Route12); err != nil {
		return err
	}
	return nil
}

func validBearerToken(token string) bool {
	if len(token) == 0 || len(token) > 512 {
		return false
	}
	padding := 0
	for _, r := range token {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
			strings.ContainsRune("._~+/-", r) {
			if padding > 0 {
				return false
			}
			continue
		}
		if r == '=' && padding < 2 {
			padding++
			continue
		}
		return false
	}
	return true
}
