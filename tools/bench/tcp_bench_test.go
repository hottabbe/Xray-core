package bench

import (
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

// BenchmarkNetPipeRawCopy measures raw Go io.Copy/net.Conn copy overhead over
// net.Pipe (in-memory synchronous pipe) for 8 KiB and 64 KiB writes.
func BenchmarkNetPipeRawCopy(b *testing.B) {
	for _, size := range []int{8192, 65536} {
		size := size
		b.Run(fmt.Sprintf("%dB", size), func(b *testing.B) {
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i)
			}
			client, server := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				_, _ = io.Copy(io.Discard, server)
			}()
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := client.Write(payload); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			_ = client.Close()
			_ = server.Close()
			<-done
		})
	}
}

// BenchmarkNetPipeBufCopy measures Xray's buf.NewWriter -> buf.NewReader ->
// buf.Copy path over net.Pipe for 8 KiB and 64 KiB payloads.
func BenchmarkNetPipeBufCopy(b *testing.B) {
	for _, size := range []int{8192, 65536} {
		size := size
		b.Run(fmt.Sprintf("%dB", size), func(b *testing.B) {
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(i)
			}
			client, server := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				reader := buf.NewReader(server)
				_ = buf.Copy(reader, discardMultiBufferWriter{})
			}()
			writer := buf.NewWriter(client)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				mb := buf.MergeBytes(nil, payload)
				if err := writer.WriteMultiBuffer(mb); err != nil {
					b.Fatal(err)
				}
			}
			b.StopTimer()
			_ = client.Close()
			_ = server.Close()
			<-done
		})
	}
}
