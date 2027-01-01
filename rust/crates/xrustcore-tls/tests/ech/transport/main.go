// Loopback peer for xrustcore-transport's xray_generated_keys_go_tls_both_directions.
// Build with go build -o "$XRUSTCORE_GO_ECH" ./rust/crates/xrustcore-tls/tests/ech/transport
package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"time"

	xray "github.com/xtls/xray-core/transport/internet/tls"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	read := func() []byte {
		if !in.Scan() {
			panic("missing input")
		}
		return must(base64.StdEncoding.DecodeString(in.Text()))
	}
	name := os.Args[2]
	var conn *tls.Conn
	if os.Args[1] == "server" {
		cfg := (&xray.Config{EchServerKeys: read()}).GetTLSConfig()
		sk := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(1), DNSNames: []string{name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}
		der := must(x509.CreateCertificate(rand.Reader, leaf, leaf, &sk.PublicKey, sk))
		cfg.GetCertificate = nil
		cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: sk}}
		listener := must(net.Listen("tcp", "127.0.0.1:0"))
		defer listener.Close()
		fmt.Println(base64.StdEncoding.EncodeToString(der))
		fmt.Println(listener.Addr())
		conn = tls.Server(must(listener.Accept()), cfg)
	} else {
		cfg := &tls.Config{
			ServerName: name, RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS13,
			EncryptedClientHelloConfigList: read(),
		}
		cfg.RootCAs.AddCert(must(x509.ParseCertificate(read())))
		conn = must(tls.Dial("tcp", os.Args[3], cfg))
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := conn.Handshake(); err != nil {
		panic(err)
	}
	if state := conn.ConnectionState(); !state.ECHAccepted || state.ServerName != name {
		panic("ECH not accepted")
	}
	if os.Args[1] == "client" {
		must(conn.Write([]byte("ping")))
	}
	var data [4]byte
	must(io.ReadFull(conn, data[:]))
	if os.Args[1] == "server" && string(data[:]) == "ping" {
		must(conn.Write([]byte("pong")))
	} else if os.Args[1] != "client" || string(data[:]) != "pong" {
		panic("unexpected data")
	}
}
