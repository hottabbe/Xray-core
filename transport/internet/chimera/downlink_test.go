package chimera

import (
	"bytes"
	"io"
	"net/http"
	"testing"
	"testing/synctest"
	"time"
)

type recordingResponseWriter struct {
	header  http.Header
	status  int
	writes  [][]byte
	flushes int
}

func (w *recordingResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *recordingResponseWriter) WriteHeader(status int) { w.status = status }

func (w *recordingResponseWriter) Write(p []byte) (int, error) {
	w.writes = append(w.writes, append([]byte(nil), p...))
	return len(p), nil
}

func (w *recordingResponseWriter) Flush() { w.flushes++ }

func TestHrayChimeraDownlinkPassesInteractiveWrites(t *testing.T) {
	writer := &recordingResponseWriter{}
	conn := newResponseConn(writer, writer)
	defer conn.Close()
	msg := []byte("interactive-echo")
	if n, err := conn.Write(msg); err != nil || n != len(msg) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if len(writer.writes) != 1 || !bytes.Equal(writer.writes[0], msg) || writer.flushes != 1 {
		t.Fatalf("interactive write was not passed through: %#v, flushes=%d", writer.writes, writer.flushes)
	}
	if conn.batchTimer != nil {
		t.Fatal("interactive write left a batch timer")
	}
}

func TestHrayChimeraDownlinkCoalescesBulkWrites(t *testing.T) {
	writer := &recordingResponseWriter{}
	conn := newResponseConn(writer, writer)
	defer conn.Close()
	payload := make([]byte, 40_000)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	for offset := 0; offset < len(payload); {
		end := offset + 8192
		if end > len(payload) {
			end = len(payload)
		}
		if n, err := conn.Write(payload[offset:end]); err != nil || n != end-offset {
			t.Fatalf("Write = %d, %v", n, err)
		}
		offset = end
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for _, chunk := range writer.writes {
		if len(chunk) > downlinkBatchSize {
			t.Fatalf("write chunk = %d, want <= %d", len(chunk), downlinkBatchSize)
		}
		got = append(got, chunk...)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("downlink differs: got %d bytes, want %d", len(got), len(payload))
	}
	if len(writer.writes) != 3 || len(writer.writes[0]) != downlinkBatchSize ||
		len(writer.writes[1]) != downlinkBatchSize {
		t.Fatalf("bulk chunk sizes = %d/%d/%d, want %d/%d/remainder",
			len(writer.writes[0]), len(writer.writes[1]), len(writer.writes[len(writer.writes)-1]),
			downlinkBatchSize, downlinkBatchSize)
	}
	if writer.flushes != len(writer.writes) {
		t.Fatalf("flushes = %d, writes = %d", writer.flushes, len(writer.writes))
	}
}

func TestHrayChimeraDownlinkFlushesPartialBatchOnTimer(t *testing.T) {
	synctest.Test(t, testPartialBatchOnTimer)
}

func TestHrayDownlinkMixedBlocks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := new(recordingResponseWriter)
		c := newResponseConn(w, w)
		var want []byte
		for i, size := range []int{2*downlinkBatchSize + 1, 4096, 3 * downlinkBatchSize, 31} {
			p := bytes.Repeat([]byte{byte(i + 1)}, size)
			want = append(want, p...)
			if n, err := c.Write(p); n != len(p) || err != nil {
				t.Fatalf("write %d: %d %v", i, n, err)
			}
			clear(p) // Write may not retain a borrowed tail.
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bytes.Join(w.writes, nil), want) || len(w.writes) != 6 || w.flushes != len(w.writes) {
			t.Fatal("mixed direct and buffered writes lost data or changed boundaries")
		}
	})
}

func testPartialBatchOnTimer(t *testing.T) {
	writer := &recordingResponseWriter{}
	conn := newResponseConn(writer, writer)
	defer conn.Close()
	chunk := bytes.Repeat([]byte{0x5a}, 4096)
	if _, err := conn.Write(chunk); err != nil {
		t.Fatal(err)
	}
	conn.mu.Lock()
	eager := len(writer.writes)
	conn.mu.Unlock()
	if eager != 0 {
		t.Fatalf("bulk write flushed eagerly: %d", eager)
	}
	time.Sleep(downlinkBatchDelay)
	synctest.Wait()
	if len(writer.writes) != 1 || !bytes.Equal(writer.writes[0], chunk) {
		t.Fatalf("partial batch was not flushed by timer: %#v", writer.writes)
	}
}

func TestHrayUploadCoalescesTailAfterFullFirstFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, w := newUploadPipe()
		defer r.Close()
		large := bytes.Repeat([]byte{1}, downlinkBatchSize+9)
		next := bytes.Repeat([]byte{2}, 4096)
		go func() {
			defer w.Close()
			_, _ = w.Write(large)
			_, _ = w.Write(next)
		}()
		p := make([]byte, downlinkBatchSize)
		if n, err := r.Read(p); n != len(p) || err != nil || !bytes.Equal(p, large[:n]) {
			t.Fatalf("first frame: n=%d err=%v", n, err)
		}
		want := bytes.Join([][]byte{large[len(p):], next}, nil)
		if n, err := r.Read(p); n != len(want) || err != nil || !bytes.Equal(p[:n], want) {
			t.Fatalf("tail + next: n=%d err=%v", n, err)
		}
	})
}

func TestHrayChimeraDownlinkRejectsWritesAfterClose(t *testing.T) {
	writer := &recordingResponseWriter{}
	conn := newResponseConn(writer, writer)
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("late")); err != io.ErrClosedPipe {
		t.Fatalf("Write after Close error = %v, want ErrClosedPipe", err)
	}
}

type failingResponseWriter struct {
	recordingResponseWriter
	short bool
}

func (w *failingResponseWriter) Write(p []byte) (int, error) {
	if w.short {
		return len(p) - 7, nil
	}
	return len(p), nil
}

func (*failingResponseWriter) FlushError() error { return io.ErrUnexpectedEOF }

func TestHrayDownlinkFailureWakesHandler(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, size := range []int{1, 4096, downlinkBatchSize} {
			w := new(failingResponseWriter)
			c := newResponseConn(w, w)
			n, err := c.Write(make([]byte, size))
			if size == 4096 {
				if err != nil {
					t.Fatal(err)
				}
				time.Sleep(downlinkBatchDelay)
				synctest.Wait()
			} else if err != io.ErrUnexpectedEOF {
				t.Errorf("size=%d: FlushError lost: %v", size, err)
			}
			select {
			case <-c.done:
			default:
				t.Errorf("size=%d: handler still waiting", size)
			}
			if err := c.Close(); err != io.ErrUnexpectedEOF || n != size {
				t.Errorf("size=%d: write=%d close=%v", size, n, err)
			}
		}
		for _, pending := range []int{0, 4096} {
			w := &failingResponseWriter{short: true}
			c := newResponseConn(w, w)
			if _, err := c.Write(make([]byte, pending)); err != nil {
				t.Fatal(err)
			}
			n, err := c.Write(make([]byte, downlinkBatchSize-pending))
			if n != downlinkBatchSize-pending-7 || err != io.ErrShortWrite {
				t.Errorf("pending=%d: short write n=%d err=%v", pending, n, err)
			}
			c.Close()
		}
	})
}

type discardResponseWriter struct{ http.ResponseWriter }

func (discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (discardResponseWriter) Flush()                      {}

func BenchmarkHrayDownlink(b *testing.B) {
	for _, tt := range []struct {
		name string
		size int
	}{{"aligned", downlinkBatchSize}, {"half", 8192}} {
		b.Run(tt.name, func(b *testing.B) {
			data := make([]byte, tt.size)
			w := discardResponseWriter{}
			b.ReportAllocs()
			b.SetBytes(int64(16 * len(data)))
			for b.Loop() {
				c := newResponseConn(w, w)
				for range 16 {
					if n, err := c.Write(data); err != nil || n != len(data) {
						b.Fatalf("wrote %d: %v", n, err)
					}
				}
				if err := c.Close(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
