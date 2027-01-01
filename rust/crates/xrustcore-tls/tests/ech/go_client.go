// Standalone crypto/tls peer for the opt-in Rust HRR + mTLS tests.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type cache struct {
	tls.ClientSessionCache
	tickets int
}

func (c *cache) Put(key string, session *tls.ClientSessionState) {
	if session != nil {
		c.tickets++
	}
	c.ClientSessionCache.Put(key, session)
}

// Keep a real ticket identity but compute the binder with a different
// session's key. This exercises the fatal path rather than ticket fallback.
func (c *cache) wrongBinder(name string, other *tls.ClientSessionState) {
	session, _ := c.Get(name)
	ticket, _, err := session.ResumptionState()
	if err != nil {
		panic(err)
	}
	_, state, err := other.ResumptionState()
	if err != nil {
		panic(err)
	}
	c.Put(name, must(tls.NewResumptionState(ticket, state)))
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	read := func() []byte {
		if !in.Scan() {
			panic("missing input")
		}
		return must(hex.DecodeString(in.Text()))
	}
	if os.Args[1] == "server" {
		server(read)
		return
	}
	if os.Args[1] == "alerts" {
		cfg := &tls.Config{EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			PrivateKey: read(), Config: read(), SendAsRetry: true,
		}}}
		for in.Scan() {
			hello := must(hex.DecodeString(in.Text()))
			a, b := net.Pipe()
			a.SetDeadline(time.Now().Add(5 * time.Second))
			go func() {
				defer b.Close()
				tls.Server(b, cfg).Handshake()
			}()
			must(a.Write(append([]byte{22, 3, 1, byte(len(hello) >> 8), byte(len(hello))}, hello...)))
			var alert [7]byte
			must(io.ReadFull(a, alert[:]))
			if alert[0] != 21 || alert[5] != 2 {
				panic("expected fatal alert")
			}
			must(os.Stdout.Write(alert[6:]))
			a.Close()
		}
		return
	}
	roots := x509.NewCertPool()
	roots.AddCert(must(x509.ParseCertificate(read())))
	sessions := &cache{ClientSessionCache: tls.NewLRUClientSessionCache(1)}
	cfg := &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		ServerName:                     "inner.test",
		RootCAs:                        roots,
		ClientSessionCache:             sessions,
		CurvePreferences:               []tls.CurveID{tls.X25519, tls.CurveP256},
		EncryptedClientHelloConfigList: read(),
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{read()},
			PrivateKey:  must(x509.ParsePKCS8PrivateKey(read())),
		}},
	}
	var first *tls.ClientSessionState
	for i, protocol := range []string{"h2", "http/1.1", "h2"} {
		cfg.NextProtos = []string{protocol}
		connect(cfg, i != 0)
		if sessions.tickets != i+1 {
			panic("expected exactly one ticket per handshake")
		}
		if i == 0 {
			first, _ = sessions.Get(cfg.ServerName)
		}
	}
	sessions.wrongBinder(cfg.ServerName, first)
	if _, err := tls.Dial("tcp", os.Args[1], cfg); err == nil || !strings.Contains(err.Error(), "error decrypting message") {
		panic(fmt.Sprintf("expected decrypt_error, got %v", err))
	}
}

func connect(cfg *tls.Config, resumed bool) {
	conn := must(tls.Dial("tcp", os.Args[1], cfg))
	defer conn.Close()
	state := conn.ConnectionState()
	if !state.ECHAccepted || state.DidResume != resumed || state.NegotiatedProtocol != cfg.NextProtos[0] {
		panic("unexpected ECH, resumption or ALPN state")
	}
	if hex.EncodeToString(conn.ConnectionState().OCSPResponse) != "30030a0103" {
		panic("missing or incorrect leaf OCSP staple")
	}
	must(fmt.Fprint(conn, "ping"))
	var pong [4]byte
	must(io.ReadFull(conn, pong[:]))
	if string(pong[:]) != "pong" {
		panic("unexpected response")
	}
}

func server(read func() []byte) {
	cfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
		NextProtos:       []string{"h2"},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			PrivateKey: read(), Config: read(),
		}},
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{read()},
			PrivateKey:  must(x509.ParsePKCS8PrivateKey(read())),
		}},
	}
	listener := must(net.Listen("tcp", "127.0.0.1:0"))
	defer listener.Close()
	fmt.Println(listener.Addr())
	for i := 0; i < 4; i++ {
		if i == 3 {
			cfg = cfg.Clone()
			cfg.MinVersion = tls.VersionTLS12
		}
		conn := tls.Server(must(listener.Accept()), cfg)
		var ping [4]byte
		must(io.ReadFull(conn, ping[:]))
		state := conn.ConnectionState()
		if state.ECHAccepted != (i != 3) || state.DidResume != (i == 1 || i == 2) ||
			state.ServerName != "inner.test" || string(ping[:]) != "ping" {
			panic("unexpected Go server state")
		}
		must(fmt.Fprint(conn, "pong"))
		conn.Close()
	}
}
