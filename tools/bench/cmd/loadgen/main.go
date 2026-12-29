// Command loadgen is a small, dependency-free loopback load generator for the
// Xray/Hray baseline. It starts a local TCP echo server, optionally dials it
// through a SOCKS5 proxy (or directly), and reports throughput / small-request
// latency / connect latency as JSON. Helper modes (freeport, wait) are used by
// tools/bench/scripts/run-baseline.sh.
package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"strconv"
	"time"
)

type latencyStats struct {
	Samples int     `json:"samples"`
	MeanUs  float64 `json:"mean_us"`
	MinUs   float64 `json:"min_us"`
	P50Us   float64 `json:"p50_us"`
	P90Us   float64 `json:"p90_us"`
	P95Us   float64 `json:"p95_us"`
	P99Us   float64 `json:"p99_us"`
	MaxUs   float64 `json:"max_us"`
}

type throughputResult struct {
	Mode        string  `json:"mode"`
	SocksProxy  string  `json:"socks_proxy"`
	PayloadSize int64   `json:"payload_bytes"`
	WarmupBytes int64   `json:"warmup_bytes"`
	ElapsedNs   int64   `json:"elapsed_ns"`
	MBPerSec    float64 `json:"mb_per_sec"`
	MbitPerSec  float64 `json:"mbit_per_sec"`
}

type latencyResult struct {
	Mode             string       `json:"mode"`
	SocksProxy       string       `json:"socks_proxy"`
	PayloadBytes     int          `json:"payload_bytes"`
	Requests         int          `json:"requests"`
	WarmupRequests   int          `json:"warmup_requests"`
	RequestLatency   latencyStats `json:"request_latency_us"`
	ConnectLatency   latencyStats `json:"connect_latency_us"`
	ConnectSamples   int          `json:"connect_samples"`
	ConnectIsTunnel  bool         `json:"connect_includes_socks_handshake"`
}

func main() {
	mode := flag.String("mode", "echo", "mode: echo | throughput | latency | freeport | wait")
	proxy := flag.String("socks", "", "SOCKS5 proxy address host:port; empty means direct")
	bytesFlag := flag.Int64("bytes", 64<<20, "payload bytes per throughput run")
	warmupBytes := flag.Int64("warmup-bytes", 4<<20, "warmup payload bytes before throughput run")
	latencyRequests := flag.Int("requests", 300, "small request count for latency measurement")
	latencyPayload := flag.Int("payload", 64, "small request payload size in bytes")
	latencyWarmup := flag.Int("warmup-requests", 20, "warmup requests for latency measurement")
	connectSamples := flag.Int("connect-samples", 50, "number of tunnel setup latency samples")
	addr := flag.String("addr", "", "address for wait mode (host:port)")
	timeout := flag.Duration("timeout", 10*time.Second, "timeout for wait mode")
	flag.Parse()

	switch *mode {
	case "freeport":
		port, err := freePort()
		if err != nil {
			fatal(err)
		}
		fmt.Println(port)
		return

	case "wait":
		if *addr == "" {
			fatal(errors.New("-addr is required for wait mode"))
		}
		ready, err := waitPort(*addr, *timeout)
		if err != nil {
			fatal(err)
		}
		fmt.Println(ready.UnixNano())
		return
	}

	ln, err := startEchoServer()
	if err != nil {
		fatal(err)
	}
	defer ln.Close()
	target := ln.Addr().String()

	switch *mode {
	case "throughput":
		res, err := runThroughput(*proxy, target, *bytesFlag, *warmupBytes)
		if err != nil {
			fatal(err)
		}
		printJSON(res)

	case "latency":
		res, err := runLatency(*proxy, target, *latencyPayload, *latencyRequests, *latencyWarmup, *connectSamples)
		if err != nil {
			fatal(err)
		}
		printJSON(res)

	case "echo":
		tp, err := runThroughput(*proxy, target, *bytesFlag, *warmupBytes)
		if err != nil {
			fatal(err)
		}
		lat, err := runLatency(*proxy, target, *latencyPayload, *latencyRequests, *latencyWarmup, *connectSamples)
		if err != nil {
			fatal(err)
		}
		printJSON(map[string]any{
			"mode":       "echo",
			"socks":      *proxy,
			"throughput": tp,
			"latency":    lat,
		})

	default:
		fatal(fmt.Errorf("unknown mode %q", *mode))
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "loadgen:", err)
	os.Exit(1)
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		fatal(err)
	}
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

func waitPort(addr string, timeout time.Duration) (time.Time, error) {
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return time.Time{}, fmt.Errorf("timeout waiting for %s", addr)
		}
		dialTimeout := 100 * time.Millisecond
		if remaining < dialTimeout {
			dialTimeout = remaining
		}
		conn, err := net.DialTimeout("tcp", addr, dialTimeout)
		if err == nil {
			ready := time.Now()
			_ = conn.Close()
			return ready, nil
		}
		time.Sleep(time.Millisecond)
	}
}

func startEchoServer() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	return ln, nil
}

func dialTarget(proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	if proxyAddr == "" {
		return net.DialTimeout("tcp", targetAddr, timeout)
	}
	return dialSOCKS5(proxyAddr, targetAddr, timeout)
}

func dialSOCKS5(proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = conn.Close()
		}
	}()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}

	// Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth).
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return nil, err
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		return nil, err
	}
	if greeting[0] != 5 || greeting[1] != 0 {
		return nil, fmt.Errorf("socks5 greeting rejected: ver=%d method=%d", greeting[0], greeting[1])
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}
	req := []byte{5, 1, 0}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 1)
			req = append(req, ip4...)
		} else {
			req = append(req, 4)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("target host too long: %q", host)
		}
		req = append(req, 3, byte(len(host)))
		req = append(req, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(port64))
	req = append(req, portBytes[:]...)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	var replyHead [4]byte
	if _, err := io.ReadFull(conn, replyHead[:]); err != nil {
		return nil, err
	}
	if replyHead[0] != 5 || replyHead[1] != 0 {
		return nil, fmt.Errorf("socks5 connect failed: ver=%d rep=%d", replyHead[0], replyHead[1])
	}
	var addrLen int
	switch replyHead[3] {
	case 1:
		addrLen = 4
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return nil, err
		}
		addrLen = int(l[0])
	case 4:
		addrLen = 16
	default:
		return nil, fmt.Errorf("socks5 unexpected address type %d", replyHead[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addrLen+2)); err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	ok = true
	return conn, nil
}

func echoTransfer(proxyAddr, targetAddr string, total int64) (time.Duration, error) {
	conn, err := dialTarget(proxyAddr, targetAddr, 5*time.Second)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
		return 0, err
	}

	chunk := make([]byte, 64<<10)
	for i := range chunk {
		chunk[i] = byte(i)
	}
	writeErr := make(chan error, 1)
	start := time.Now()
	go func() {
		remaining := total
		for remaining > 0 {
			n := int64(len(chunk))
			if n > remaining {
				n = remaining
			}
			if _, err := conn.Write(chunk[:n]); err != nil {
				writeErr <- err
				return
			}
			remaining -= n
		}
		writeErr <- nil
	}()

	buf := make([]byte, len(chunk))
	remaining := total
	for remaining > 0 {
		n := int64(len(buf))
		if n > remaining {
			n = remaining
		}
		if _, err := io.ReadFull(conn, buf[:n]); err != nil {
			return 0, fmt.Errorf("read echo: %w", err)
		}
		remaining -= n
	}
	if err := <-writeErr; err != nil {
		return 0, fmt.Errorf("write: %w", err)
	}
	elapsed := time.Since(start)
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return 0, err
	}
	return elapsed, nil
}

func runThroughput(proxyAddr, targetAddr string, total, warmup int64) (throughputResult, error) {
	if total <= 0 {
		return throughputResult{}, errors.New("throughput bytes must be positive")
	}
	if warmup > 0 {
		if _, err := echoTransfer(proxyAddr, targetAddr, warmup); err != nil {
			return throughputResult{}, fmt.Errorf("warmup: %w", err)
		}
	}
	elapsed, err := echoTransfer(proxyAddr, targetAddr, total)
	if err != nil {
		return throughputResult{}, err
	}
	sec := elapsed.Seconds()
	mbPerSec := (float64(total) / 1e6) / sec
	return throughputResult{
		Mode:        "throughput",
		SocksProxy:  proxyAddr,
		PayloadSize: total,
		WarmupBytes: warmup,
		ElapsedNs:   elapsed.Nanoseconds(),
		MBPerSec:    mbPerSec,
		MbitPerSec:  mbPerSec * 8,
	}, nil
}

func runLatency(proxyAddr, targetAddr string, payloadSize, requests, warmup, connectSamples int) (latencyResult, error) {
	if payloadSize <= 0 || requests <= 0 {
		return latencyResult{}, errors.New("payload and requests must be positive")
	}
	conn, err := dialTarget(proxyAddr, targetAddr, 5*time.Second)
	if err != nil {
		return latencyResult{}, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
		return latencyResult{}, err
	}

	payload := make([]byte, payloadSize)
	for i := range payload {
		payload[i] = byte(i)
	}
	reply := make([]byte, payloadSize)
	echoOnce := func() error {
		if err := writeAll(conn, payload); err != nil {
			return err
		}
		if _, err := io.ReadFull(conn, reply); err != nil {
			return err
		}
		return nil
	}
	for i := 0; i < warmup; i++ {
		if err := echoOnce(); err != nil {
			return latencyResult{}, fmt.Errorf("latency warmup: %w", err)
		}
	}
	samples := make([]time.Duration, requests)
	for i := 0; i < requests; i++ {
		start := time.Now()
		if err := echoOnce(); err != nil {
			return latencyResult{}, fmt.Errorf("latency request: %w", err)
		}
		samples[i] = time.Since(start)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return latencyResult{}, err
	}

	connect := make([]time.Duration, 0, connectSamples)
	for i := 0; i < connectSamples; i++ {
		start := time.Now()
		c, err := dialTarget(proxyAddr, targetAddr, 5*time.Second)
		if err != nil {
			return latencyResult{}, fmt.Errorf("connect sample: %w", err)
		}
		connect = append(connect, time.Since(start))
		_ = c.Close()
	}

	return latencyResult{
		Mode:            "latency",
		SocksProxy:      proxyAddr,
		PayloadBytes:    payloadSize,
		Requests:        requests,
		WarmupRequests:  warmup,
		RequestLatency:  summarizeDurations(samples),
		ConnectLatency:  summarizeDurations(connect),
		ConnectSamples:  connectSamples,
		ConnectIsTunnel: proxyAddr != "",
	}, nil
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func summarizeDurations(samples []time.Duration) latencyStats {
	if len(samples) == 0 {
		return latencyStats{}
	}
	ns := make([]int64, len(samples))
	var sum int64
	for i, d := range samples {
		ns[i] = d.Nanoseconds()
		sum += ns[i]
	}
	sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
	us := func(v int64) float64 { return float64(v) / 1000.0 }
	return latencyStats{
		Samples: len(ns),
		MeanUs:  us(sum / int64(len(ns))),
		MinUs:   us(ns[0]),
		P50Us:   us(percentileNearestRank(ns, 50)),
		P90Us:   us(percentileNearestRank(ns, 90)),
		P95Us:   us(percentileNearestRank(ns, 95)),
		P99Us:   us(percentileNearestRank(ns, 99)),
		MaxUs:   us(ns[len(ns)-1]),
	}
}

func percentileNearestRank(sorted []int64, p float64) int64 {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil(p / 100.0 * float64(len(sorted))))
	if rank < 1 {
		rank = 1
	}
	if rank > len(sorted) {
		rank = len(sorted)
	}
	return sorted[rank-1]
}
