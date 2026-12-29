package chimera

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

// This protocol is configured on both endpoints. It is not HTTPS without
// ALPN: the listener identifies the protocol inside TLS before the client
// can send even the first HTTP/2 header block (including Authorization).
const tunnelGreeting = "Chimera/1\n"

func checkTunnelTLS(tc *xraytls.Config) error {
	if tc == nil || tc.MinVersion != "1.3" || tc.MaxVersion != "1.3" ||
		tc.EnableSessionResumption || len(tc.NextProtocol) != 0 || tc.Fingerprint != "" ||
		len(tc.VerifyPeerCertByName) != 0 || len(tc.PinnedPeerCertSha256) != 0 ||
		len(tc.EchServerKeys) != 0 || tc.EchConfigList != "" ||
		(tc.MasterKeyLog != "" && tc.MasterKeyLog != "none") {
		return errors.New("chimera: invalid dedicated TLS 1.3 tunnel settings")
	}
	return nil
}

func tunnelHelloSpec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS13,
		TLSVersMax: utls.VersionTLS13,
		CipherSuites: []uint16{
			utls.TLS_AES_128_GCM_SHA256, utls.TLS_AES_256_GCM_SHA384, utls.TLS_CHACHA20_POLY1305_SHA256,
		},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256, utls.CurveP384}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.ECDSAWithP256AndSHA256, utls.ECDSAWithP384AndSHA384, utls.ECDSAWithP521AndSHA512,
				utls.PSSWithSHA256, utls.PSSWithSHA384, utls.PSSWithSHA512, utls.Ed25519,
				utls.PKCS1WithSHA256, utls.PKCS1WithSHA384, utls.PKCS1WithSHA512,
			}},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS13}},
			&utls.KeyShareExtension{KeyShares: []utls.KeyShare{{Group: utls.X25519}}},
		},
	}
}

func expectTunnelGreeting(ctx context.Context, conn net.Conn) error {
	if err := conn.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Now()) })
	var greeting [len(tunnelGreeting)]byte
	_, err := io.ReadFull(conn, greeting[:])
	if !stop() || ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if string(greeting[:]) != tunnelGreeting {
		return errors.New("chimera: unexpected TLS tunnel greeting")
	}
	return conn.SetReadDeadline(time.Time{})
}

// Do not block Accept on TLS: the http.Server worker owns the handshake
// and its read deadline. Only data connections reach the HTTP/2 parser.
type tunnelListener struct {
	net.Listener
	token string
}

func newTunnelListener(ln net.Listener, tc *tls.Config, host, token string) net.Listener {
	tc.NextProtos = nil
	tc.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !strings.EqualFold(hello.ServerName, host) || len(hello.SupportedProtos) != 0 {
			return nil, errors.New("chimera: unexpected TLS tunnel SNI or ALPN")
		}
		return nil, nil
	}
	return tunnelListener{tls.NewListener(ln, tc), token}
}

func (l tunnelListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &tunnelConn{Conn: conn, token: l.token}, nil
}

type tunnelConn struct {
	net.Conn
	token string
	once  sync.Once
	err   error
}

func (c *tunnelConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var n int
	c.once.Do(func() {
		if c.err = c.SetWriteDeadline(time.Now().Add(4 * time.Second)); c.err != nil {
			return
		}
		// The first TLS Write completes the handshake before sending data.
		if _, c.err = io.WriteString(c.Conn, tunnelGreeting); c.err != nil {
			return
		}
		if c.err = c.SetWriteDeadline(time.Time{}); c.err != nil {
			return
		}
		// The HTTP/2 preface starts with 'P'. A binary first byte selects
		// a control-only connection for its entire life, never a VLESS stream.
		n, c.err = io.ReadFull(c.Conn, p[:1])
		if c.err == nil && p[0] == companionVersion {
			serveCompanion(c.Conn.(*tls.Conn), c.token)
			c.Conn.Close()
			n, c.err = 0, io.EOF
		}
	})
	if n != 0 || c.err != nil {
		return n, c.err
	}
	return c.Conn.Read(p)
}
