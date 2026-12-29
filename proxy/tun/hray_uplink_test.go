package tun

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func TestHrayUplinkSharesOneBudgetAcrossReaders(t *testing.T) {
	t.Setenv("hray.uplink.kibps", "32")
	pacer := newHrayUplinkPacer(context.Background())
	if pacer == nil {
		t.Fatal("configured pacer must be enabled")
	}
	synctest.Test(t, func(t *testing.T) {
		defer pacer.cancel()
		payload := bytes.Repeat([]byte{7}, buf.Size)
		read := func() {
			t.Helper()
			reader := hrayPacedReader{ctx: pacer.ctx, conn: bytes.NewReader(payload), pacer: pacer}
			blocks, err := reader.ReadMultiBuffer()
			defer buf.ReleaseMulti(blocks)
			if err != nil || len(blocks) != 1 || !bytes.Equal(blocks[0].Bytes(), payload) {
				t.Fatalf("pacer changed a read: len=%d err=%v", blocks.Len(), err)
			}
		}
		start := time.Now()
		read()
		if elapsed := time.Since(start); elapsed != 0 {
			t.Fatalf("first read took %s", elapsed)
		}
		read()
		want := time.Duration(buf.Size) * time.Second / (32 * 1024)
		if elapsed := time.Since(start); elapsed != want {
			t.Fatalf("second reader took %s, want %s from shared budget", elapsed, want)
		}
	})
}

func TestHrayUplinkCancellationReleasesWaitingReader(t *testing.T) {
	t.Setenv("hray.uplink.kibps", "32")
	pacer := newHrayUplinkPacer(context.Background())
	synctest.Test(t, func(t *testing.T) {
		defer pacer.cancel()
		pacer.limiter.AllowN(time.Now(), buf.Size)
		reader := hrayPacedReader{
			ctx: pacer.ctx, conn: bytes.NewReader(make([]byte, buf.Size)), pacer: pacer,
		}
		result := make(chan error, 1)
		go func() {
			blocks, err := reader.ReadMultiBuffer()
			buf.ReleaseMulti(blocks)
			result <- err
		}()
		synctest.Wait()
		pacer.cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatalf("blocked reader returned %v, want cancellation", err)
		}
	})
}
