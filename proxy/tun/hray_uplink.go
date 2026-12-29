package tun

import (
	"context"
	"io"
	"strconv"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/platform"
	"golang.org/x/time/rate"
)

type hrayUplinkPacer struct {
	ctx     context.Context
	cancel  context.CancelFunc
	limiter *rate.Limiter
}

func newHrayUplinkPacer(ctx context.Context) *hrayUplinkPacer {
	raw := platform.NewEnvFlag("hray.uplink.kibps").GetValue(func() string { return "0" })
	value, err := strconv.Atoi(raw)
	if err != nil || value < 32 || value > 32768 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	errors.LogDebug(ctx, "hray.uplink.pacing kib_per_sec=", value)
	return &hrayUplinkPacer{ctx: ctx, cancel: cancel, limiter: rate.NewLimiter(rate.Limit(value*1024), buf.Size)}
}

// Bound each read instead of emptying the TUN TCP receive queue. Waiting here
// slows the producer before routing/TLS and does not block the TUN packet loop.
type hrayPacedReader struct {
	ctx   context.Context
	conn  io.Reader
	pacer *hrayUplinkPacer
}

func (r *hrayPacedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	block, readErr := buf.ReadBuffer(r.conn)
	if block == nil {
		return nil, readErr
	}
	if err := r.pacer.limiter.WaitN(r.ctx, int(block.Len())); err != nil {
		block.Release()
		return nil, err
	}
	return buf.MultiBuffer{block}, readErr
}
