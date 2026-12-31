// Standalone crypto/tls peer for the opt-in Rust HRR + mTLS test.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"os"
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
		return must(hex.DecodeString(in.Text()))
	}
	roots := x509.NewCertPool()
	roots.AddCert(must(x509.ParseCertificate(read())))
	cfg := &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		ServerName:                     "inner.test",
		RootCAs:                        roots,
		CurvePreferences:               []tls.CurveID{tls.X25519, tls.CurveP256},
		EncryptedClientHelloConfigList: read(),
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{read()},
			PrivateKey:  must(x509.ParsePKCS8PrivateKey(read())),
		}},
	}
	conn := must(tls.Dial("tcp", os.Args[1], cfg))
	defer conn.Close()
	if !conn.ConnectionState().ECHAccepted {
		panic("ECH not accepted")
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
