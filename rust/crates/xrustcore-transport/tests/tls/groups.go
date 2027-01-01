// Standalone crypto/tls oracle for the opt-in Rust group matrix.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func main() {
	dir := os.Args[1]
	pair := must(tls.LoadX509KeyPair(dir+"/cert", dir+"/key"))
	roots := x509.NewCertPool()
	roots.AddCert(must(x509.ParseCertificate(pair.Certificate[0])))
	listener := must(net.Listen("tcp", "127.0.0.1:0"))
	defer listener.Close()
	fmt.Println(listener.Addr())
	for _, group := range []tls.CurveID{
		tls.CurveP521, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519MLKEM768,
	} {
		cfg := &tls.Config{
			MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair},
			CurvePreferences: []tls.CurveID{group}, ServerName: "transport.test", RootCAs: roots,
		}
		peer := tls.Server(must(listener.Accept()), cfg)
		check(peer, group)
		peer = must(tls.Dial("tcp", os.Args[2], cfg))
		check(peer, group)
	}
}

func check(c *tls.Conn, group tls.CurveID) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	must(fmt.Fprint(c, "ping"))
	var buf [4]byte
	must(io.ReadFull(c, buf[:]))
	if string(buf[:]) != "pong" || c.ConnectionState().CurveID != group {
		panic(group.String())
	}
}
