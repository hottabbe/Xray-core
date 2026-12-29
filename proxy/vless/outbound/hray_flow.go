package outbound

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// hrayLazyPeek bounds how long a silent TCP flow may delay the outer dial.
// Client-first protocols return immediately; flows closed with no payload skip
// the dial entirely.
const hrayLazyPeek = 100 * time.Millisecond

// hrayFlowCounter is a plain non-registered counter. Wrapping the transport
// connection in stat.CounterConnection lets the core itself add bytes after
// Vision switches to direct copy, including the readv/splice path.
type hrayFlowCounter struct {
	v atomic.Int64
}

func (c *hrayFlowCounter) Value() int64 { return c.v.Load() }

func (c *hrayFlowCounter) Set(n int64) int64 { return c.v.Swap(n) }

func (c *hrayFlowCounter) Add(n int64) int64 { return c.v.Add(n) }

type hrayCombinedReadCounter struct {
	*hrayFlowCounter
	other stats.Counter
}

func (c hrayCombinedReadCounter) Add(n int64) int64 {
	c.other.Add(n)
	return c.hrayFlowCounter.Add(n)
}

// hrayFlow emits one aggregate line per proxied flow at close. It is only
// visible when the caller enables debug logging; it never carries payload or
// domain names.
type hrayFlow struct {
	ctx     context.Context
	start   time.Time
	server  string
	target  string
	rx      *hrayFlowCounter
	tx      *hrayFlowCounter
	wrapped *stat.CounterConnection
}

func newHrayFlow(ctx context.Context, server, target string) *hrayFlow {
	return &hrayFlow{
		ctx:    ctx,
		start:  time.Now(),
		server: server,
		target: target,
		rx:     &hrayFlowCounter{},
		tx:     &hrayFlowCounter{},
	}
}

func (f *hrayFlow) wrap(conn stat.Connection) stat.Connection {
	// Only downlink uses the connection counters: the core's buffered writer
	// flushes its first block through an io.Writer fast path that drops the
	// write counter. Uplink is counted by hrayCountingWriter instead.
	f.wrapped = &stat.CounterConnection{
		Connection:  conn,
		ReadCounter: f.rx,
	}
	if counted, ok := conn.(*stat.CounterConnection); ok {
		f.wrapped.Connection = counted.Connection
		f.wrapped.WriteCounter = counted.WriteCounter
		if counted.ReadCounter != nil {
			f.wrapped.ReadCounter = hrayCombinedReadCounter{f.rx, counted.ReadCounter}
		}
	}
	return f.wrapped
}

// hrayCountingWriter counts payload handed to the VLESS body writer, including
// the first block that the buffered writer flushes without a stats counter.
type hrayCountingWriter struct {
	writer  buf.Writer
	counter *hrayFlowCounter
}

func (w *hrayCountingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	n := mb.Len()
	err := w.writer.WriteMultiBuffer(mb)
	if n > 0 {
		w.counter.Add(int64(n))
	}
	return err
}

func (f *hrayFlow) finish() {
	errors.LogInfo(f.ctx, "hray.flow target=", f.target, " via=", f.server,
		" dur_ms=", time.Since(f.start).Milliseconds(),
		" rx=", f.rx.Value(), " tx=", f.tx.Value(), hrayTCPInfo(f.wrapped))
}
