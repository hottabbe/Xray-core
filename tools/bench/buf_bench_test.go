package bench

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

var benchSink int

type discardMultiBufferWriter struct{}

func (discardMultiBufferWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	buf.ReleaseMulti(mb)
	return nil
}

func benchmarkPayloads(b *testing.B, fn func(b *testing.B, payload []byte)) {
	for _, size := range []int{8192, 65536} {
		size := size
		b.Run(fmt.Sprintf("%dB", size), func(b *testing.B) {
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i)
			}
			fn(b, payload)
		})
	}
}

// BenchmarkBufferWriteRead covers Buffer allocation/write/read/release using
// the bytespool-backed sizes 8 KiB and 64 KiB.
func BenchmarkBufferWriteRead(b *testing.B) {
	benchmarkPayloads(b, func(b *testing.B, payload []byte) {
		out := make([]byte, len(payload))
		b.SetBytes(int64(len(payload)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			var ab *buf.Buffer
			if len(payload) == buf.Size {
				ab = buf.New()
			} else {
				ab = buf.NewWithSize(int32(len(payload)))
			}
			if _, err := ab.Write(payload); err != nil {
				b.Fatal(err)
			}
			benchSink = copy(out, ab.Bytes())
			ab.Release()
		}
	})
}

// BenchmarkMultiBufferCopy measures copying a pre-built MultiBuffer (one 8 KiB
// Buffer per chunk) into a contiguous byte slice.
func BenchmarkMultiBufferCopy(b *testing.B) {
	benchmarkPayloads(b, func(b *testing.B, payload []byte) {
		mb := buf.MergeBytes(nil, payload)
		b.Cleanup(func() { buf.ReleaseMulti(mb) })
		out := make([]byte, len(payload))
		b.SetBytes(int64(len(payload)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchSink = mb.Copy(out)
		}
	})
}

// BenchmarkMultiBufferLifecycle measures building a MultiBuffer from bytes
// (pooled Buffer allocations + copy) and releasing it.
func BenchmarkMultiBufferLifecycle(b *testing.B) {
	benchmarkPayloads(b, func(b *testing.B, payload []byte) {
		b.SetBytes(int64(len(payload)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			mb := buf.MergeBytes(nil, payload)
			benchSink = int(mb.Len())
			buf.ReleaseMulti(mb)
		}
	})
}

// BenchmarkBufCopy measures the main buf.Copy read/write loop from a byte
// reader to a MultiBuffer sink that releases incoming buffers.
func BenchmarkBufCopy(b *testing.B) {
	benchmarkPayloads(b, func(b *testing.B, payload []byte) {
		b.SetBytes(int64(len(payload)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			reader := buf.NewReader(bytes.NewReader(payload))
			if err := buf.Copy(reader, discardMultiBufferWriter{}); err != nil {
				b.Fatal(err)
			}
		}
	})
}
