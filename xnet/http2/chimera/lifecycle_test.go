package http2

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2/hpack"
)

func TestHrayCancelBlockedPreface(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, peer := net.Pipe()
		defer peer.Close()
		tr := &Transport{DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
			return conn, nil
		}}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() {
			_, err := tr.dialClientConn(ctx, "relay.test:443", false)
			result <- err
		}()
		synctest.Wait()
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("dial: %v", err)
		}
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("client socket left open: %v", err)
		}
	})
}

func TestHraySlowConsumer(t *testing.T) {
	var b dataBuffer
	var want bytes.Buffer
	tmp := make([]byte, 1379)
	drain := func() {
		t.Helper()
		n, err := b.Read(tmp)
		if err != nil || n == 0 || !bytes.Equal(tmp[:n], want.Next(n)) || b.Len() != want.Len() {
			t.Fatalf("fragmented read: n=%d err=%v buffered=%d want=%d", n, err, b.Len(), want.Len())
		}
	}
	for round := range 3 {
		for i := range 2000 {
			p := bytes.Repeat([]byte{byte(i + round)}, (i*37)%1999+1)
			b.Write(p)
			want.Write(p)
			if i%4 != 0 {
				drain()
			}
		}
		for want.Len() != 0 {
			drain()
		}
	}
}

func BenchmarkHrayQueuedData(b *testing.B) {
	for _, tt := range []struct {
		name string
		size int
	}{{"fragmented", 1024}, {"full", 16384}} {
		b.Run(tt.name, func(b *testing.B) {
			const size = 6 << 20
			block := make([]byte, tt.size)
			dst := make([]byte, 32<<10)
			var q dataBuffer
			b.SetBytes(size)
			b.ReportAllocs()
			for b.Loop() {
				for range size / len(block) {
					q.Write(block)
				}
				for q.Len() > 0 {
					q.Read(dst)
				}
			}
		})
	}
}

func TestHrayDiscardedDataCredit(t *testing.T) {
	const size = 8192
	for _, mode := range []string{"before-headers", "after-end", "head", "canceled", "over-window", "final-padding"} {
		t.Run(mode, func(t *testing.T) {
			var wire bytes.Buffer
			bw := bufio.NewWriter(&wire)
			cc := &ClientConn{t: &Transport{}, nextStreamID: 3, bw: bw, fr: NewFramer(bw, nil)}
			cs := &clientStream{cc: cc, ID: 1, pastHeaders: true, abort: make(chan struct{}), peerClosed: make(chan struct{})}
			cc.streams = map[uint32]*clientStream{1: cs}
			cc.inflow.init(size)
			cs.inflow.init(size)
			want := ErrCodeProtocol
			switch mode {
			case "before-headers":
				cs.pastHeaders = false
			case "after-end":
				cs.readClosed = true
				want = ErrCodeStreamClosed
			case "head":
				cs.isHead = true
			case "canceled":
				cs.readAborted = true
			case "over-window":
				cs.readAborted = true
				cc.inflow.init(size - 1)
			case "final-padding":
				cs.bufPipe.setBuffer(new(bytes.Buffer))
			}
			var src bytes.Buffer
			if err := NewFramer(&src, nil).WriteDataPadded(1, true, make([]byte, size-8), make([]byte, 7)); err != nil {
				t.Fatal(err)
			}
			f, err := NewFramer(nil, &src).ReadFrame()
			if err != nil {
				t.Fatal(err)
			}
			err = (&clientConnReadLoop{cc: cc}).processData(f.(*DataFrame))
			if mode == "over-window" {
				if err != ConnectionError(ErrCodeFlowControl) || cc.inflow.avail != size-1 || cc.inflow.unsent != 0 {
					t.Fatalf("invalid frame changed credit: %v, %+v", err, cc.inflow)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "final-padding" {
				if cs.inflow.avail != 0 || wire.Len() != 13 {
					t.Fatalf("stream credit after END_STREAM: %x", wire.Bytes())
				}
				return
			}
			if mode != "canceled" {
				var se StreamError
				if !errors.As(cs.abortErr, &se) || se.Code != want {
					t.Errorf("stream error=%v want %v", cs.abortErr, want)
				}
			}
			f, err = NewFramer(nil, &wire).ReadFrame()
			wu, ok := f.(*WindowUpdateFrame)
			if err != nil || !ok || wu.StreamID != 0 || wu.Increment != size || wire.Len() != 0 {
				t.Fatalf("connection refund: %v %v, extra bytes=%d", f, err, wire.Len())
			}
		})
	}
}

func TestHrayMalformedTrailersAreLocal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		end   bool
		field hpack.HeaderField
	}{
		{"missing-end", false, hpack.HeaderField{Name: "x-result", Value: "ok"}},
		{"pseudo", true, hpack.HeaderField{Name: ":status", Value: "200"}},
		{"connection", true, hpack.HeaderField{Name: "connection", Value: "close"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var in, block bytes.Buffer
			fr := NewFramer(&in, nil)
			enc := hpack.NewEncoder(&block)
			for i, field := range []hpack.HeaderField{tc.field, {Name: "x-result", Value: "ok"}} {
				block.Reset()
				if err := enc.WriteField(field); err != nil {
					t.Fatal(err)
				}
				if err := fr.WriteHeaders(HeadersFrameParam{StreamID: uint32(1 + 2*i), EndHeaders: true, EndStream: i == 1 || tc.end, BlockFragment: block.Bytes()}); err != nil {
					t.Fatal(err)
				}
			}
			cc := &ClientConn{streams: make(map[uint32]*clientStream), nextStreamID: 5}
			rl := clientConnReadLoop{cc: cc}
			fr = NewFramer(nil, &in)
			fr.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
			for _, id := range []uint32{1, 3} {
				cs := &clientStream{cc: cc, ID: id, pastHeaders: true, abort: make(chan struct{}), peerClosed: make(chan struct{})}
				cc.streams[id] = cs
				f, err := fr.ReadFrame()
				if err != nil {
					t.Fatal(err)
				}
				if err := rl.processHeaders(f.(*MetaHeadersFrame)); err != nil {
					t.Fatalf("connection error: %v", err)
				}
				if id == 1 {
					var se StreamError
					if !errors.As(cs.abortErr, &se) || se.Code != ErrCodeProtocol || cs.trailer != nil {
						t.Fatalf("accepted malformed trailers: %v, %v", cs.abortErr, cs.trailer)
					}
				} else if !cs.readClosed || cs.trailer.Get("X-Result") != "ok" {
					t.Fatalf("neighbor: %v", cs.trailer)
				}
			}
		})
	}
}

func TestHrayConnectionTermination(t *testing.T) {
	for _, mode := range []string{"idle-goaway", "bad-setting", "idle-reset", "idle-window", "unsolicited-headers"} {
		t.Run(mode, func(t *testing.T) {
			c, peer := net.Pipe()
			defer peer.Close()
			defer c.Close()
			peer.SetDeadline(time.Now().Add(2 * time.Second))
			ready := make(chan *ClientConn, 1)
			go func() { cc, _ := (&Transport{}).NewClientConn(c); ready <- cc }()
			if _, err := io.CopyN(io.Discard, peer, int64(len(clientPreface))); err != nil {
				t.Fatal(err)
			}
			fr := NewFramer(peer, peer)
			for range 2 {
				if _, err := fr.ReadFrame(); err != nil {
					t.Fatal(err)
				}
			}
			cc := <-ready
			if cc == nil {
				t.Fatal("failed to create client")
			}
			defer cc.Close()
			if err := fr.WriteSettings(); err != nil {
				t.Fatal(err)
			}
			if f, err := fr.ReadFrame(); err != nil || !f.(*SettingsFrame).IsAck() {
				t.Fatalf("SETTINGS ack: %v %v", f, err)
			}
			var err error
			switch mode {
			case "idle-goaway":
				err = fr.WriteGoAway(0, ErrCodeNo, nil)
			case "bad-setting":
				err = fr.WriteSettings(Setting{SettingNoRFC7540Priorities, 2})
			case "idle-reset":
				err = fr.WriteRSTStream(1, ErrCodeCancel)
			case "idle-window":
				err = fr.WriteWindowUpdate(3, 1)
			case "unsolicited-headers":
				err = fr.WriteHeaders(HeadersFrameParam{StreamID: 2, EndHeaders: true, BlockFragment: []byte{0x88}})
			}
			if err != nil {
				t.Fatal(err)
			}
			f, err := fr.ReadFrame()
			if mode == "idle-goaway" {
				if err != io.EOF {
					t.Fatalf("idle socket: %v, %v", f, err)
				}
			} else if g, ok := f.(*GoAwayFrame); !ok || g.ErrCode != ErrCodeProtocol || g.LastStreamID != 0 {
				t.Fatalf("missing GOAWAY: %v %v", f, err)
			}
		})
	}
}

func TestHrayConcurrencyWakeup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cc := &ClientConn{t: &Transport{}, nextStreamID: 1, strictMaxConcurrentStreams: true, seenSettings: true}
		cc.cond = sync.NewCond(&cc.mu)
		cs := &clientStream{cc: cc, ctx: context.Background(), abort: make(chan struct{})}
		result := make(chan error, 1)
		go func() {
			cc.mu.Lock()
			defer cc.mu.Unlock()
			result <- cc.awaitOpenSlotForStreamLocked(cs)
		}()
		synctest.Wait()
		var wire bytes.Buffer
		NewFramer(&wire, nil).WriteSettings(Setting{SettingMaxConcurrentStreams, 1})
		f, err := NewFramer(nil, &wire).ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		if err := (&clientConnReadLoop{cc: cc}).processSettingsNoWrite(f.(*SettingsFrame)); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case err := <-result:
			if err != nil {
				t.Fatal(err)
			}
		default:
			cc.cond.Broadcast()
			t.Fatal("request remained asleep after peer raised concurrency limit")
		}
	})
}
