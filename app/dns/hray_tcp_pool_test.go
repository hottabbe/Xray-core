package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/url"
	"testing"
	"time"

	dns_feature "github.com/xtls/xray-core/app/dns/types"
	"golang.org/x/net/dns/dnsmessage"
)

func newPoolPipe(t *testing.T, dials *int) (*hrayDNSConnPool, net.Conn) {
	t.Helper()
	pool, server := net.Pipe()
	return newHrayDNSConnPool(2, time.Minute, func(context.Context) (net.Conn, error) {
		*dials++
		return pool, nil
	}), server
}

func TestHrayDNSPoolReusesIdleConnection(t *testing.T) {
	dials := 0
	pool, server := newPoolPipe(t, &dials)
	defer server.Close()
	defer pool.Close()
	first, reused, err := pool.acquire(context.Background())
	if err != nil || reused {
		t.Fatalf("initial acquire: %v %v", reused, err)
	}
	pool.release(first)
	second, reused, err := pool.acquire(context.Background())
	if err != nil || !reused || second != first || dials != 1 {
		t.Fatalf("second acquire: reused=%v dials=%d err=%v", reused, dials, err)
	}
	pool.release(second)
	pool.Close()
	if _, _, err := pool.acquire(context.Background()); err == nil {
		t.Fatal("closed pool returned a connection")
	}
}

func TestHrayDNSPoolCapsIdleAndExpires(t *testing.T) {
	dials := 0
	var servers []net.Conn
	pool := newHrayDNSConnPool(2, 20*time.Millisecond, func(context.Context) (net.Conn, error) {
		dials++
		client, server := net.Pipe()
		servers = append(servers, server)
		return client, nil
	})
	defer func() {
		pool.Close()
		for _, server := range servers {
			server.Close()
		}
	}()
	var conns []net.Conn
	for range 3 {
		conn, _, err := pool.acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	for _, conn := range conns {
		pool.release(conn)
	}
	pool.mu.Lock()
	idle := len(pool.idle)
	pool.mu.Unlock()
	if idle != 2 || dials != 3 {
		t.Fatalf("idle=%d dials=%d", idle, dials)
	}
	time.Sleep(80 * time.Millisecond)
	conn, reused, err := pool.acquire(context.Background())
	if err != nil || reused || dials != 4 {
		t.Fatalf("expired acquire: reused=%v dials=%d err=%v", reused, dials, err)
	}
	pool.release(conn)
}

func hrayDNSAnswer(t *testing.T, query []byte) []byte {
	t.Helper()
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		t.Fatal(err)
	}
	question, err := parser.Question()
	if err != nil {
		t.Fatal(err)
	}
	message := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: header.ID, Response: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{question},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
		}},
	}
	out, err := message.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func runHrayDNSUpstream(t *testing.T, closeAfterEach bool) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{}, 16)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			go func(conn net.Conn) {
				defer conn.Close()
				var header [2]byte
				if _, err := io.ReadFull(conn, header[:]); err != nil {
					return
				}
				query := make([]byte, binary.BigEndian.Uint16(header[:]))
				if _, err := io.ReadFull(conn, query); err != nil {
					return
				}
				answer := hrayDNSAnswer(t, query)
				_, _ = conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...))
				if closeAfterEach {
					return
				}
				for {
					if _, err := io.ReadFull(conn, header[:]); err != nil {
						return
					}
					query = make([]byte, binary.BigEndian.Uint16(header[:]))
					if _, err := io.ReadFull(conn, query); err != nil {
						return
					}
					answer = hrayDNSAnswer(t, query)
					if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(answer))), answer...)); err != nil {
						return
					}
				}
			}(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), accepted
}

func TestHrayTCPNameServerReusesAndRetries(t *testing.T) {
	for _, closeAfterEach := range []bool{false, true} {
		address, accepted := runHrayDNSUpstream(t, closeAfterEach)
		u, err := url.Parse("tcp+local://" + address)
		if err != nil {
			t.Fatal(err)
		}
		server, err := NewTCPLocalNameServer(u, false, false, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"one.test.", "two.test."} {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			ips, _, err := server.QueryIP(ctx, name, dns_feature.IPOption{IPv4Enable: true})
			cancel()
			if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("192.0.2.1")) {
				t.Fatalf("close=%v query %s: %v %v", closeAfterEach, name, ips, err)
			}
		}
		// One accept for a reused connection, two when the upstream closes the first.
		time.Sleep(20 * time.Millisecond)
		want := 1
		if closeAfterEach {
			want = 2
		}
		if len(accepted) != want {
			t.Fatalf("close=%v accepted=%d want=%d", closeAfterEach, len(accepted), want)
		}
		server.Close()
	}
}
