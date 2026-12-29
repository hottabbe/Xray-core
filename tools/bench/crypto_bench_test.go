package bench

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xcrypto "github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/vmess"
	vmessencoding "github.com/xtls/xray-core/proxy/vmess/encoding"
	"golang.org/x/crypto/chacha20poly1305"
)

func newVMessHeaderFixture(b *testing.B) (*protocol.RequestHeader, *vmess.TimedUserValidator, *vmessencoding.SessionHistory) {
	b.Helper()
	ctx := context.Background()
	account, err := (&vmess.Account{Id: benchUUID}).AsAccount()
	if err != nil {
		b.Fatal(err)
	}
	user := &protocol.MemoryUser{Email: "bench@example.com", Account: account}
	if mem, ok := account.(*vmess.MemoryAccount); ok {
		b.Cleanup(func() {
			if mem.Cancel != nil {
				mem.Cancel()
			}
		})
	}
	validator := vmess.NewTimedUserValidator(ctx)
	if err := validator.Add(user); err != nil {
		b.Fatal(err)
	}
	history := vmessencoding.NewSessionHistory()
	b.Cleanup(func() { _ = history.Close() })
	header := &protocol.RequestHeader{
		Version:  1,
		User:     user,
		Command:  protocol.RequestCommandTCP,
		Address:  net.DomainAddress("www.example.com"),
		Port:     443,
		Security: protocol.SecurityType_AES128_GCM,
	}
	return header, validator, history
}

// BenchmarkVMessRequestHeaderRoundTrip measures client AEAD request header
// sealing plus server AEAD header opening/replay-check for one connection.
func BenchmarkVMessRequestHeaderRoundTrip(b *testing.B) {
	header, validator, history := newVMessHeaderFixture(b)
	var out bytes.Buffer
	out.Grow(256)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out.Reset()
		client := vmessencoding.NewClientSession(ctx, 0)
		if err := client.EncodeRequestHeader(header, &out); err != nil {
			b.Fatal(err)
		}
		server := vmessencoding.NewServerSession(validator, history)
		if _, err := server.DecodeRequestHeader(bytes.NewReader(out.Bytes()), false); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkVMessAEADChunkWrite measures the authenticated chunk writer used by
// VMess/Shadowsocks AEAD streams for 8 KiB and 64 KiB payloads. Output goes to
// io.Discard and input buffers are pooled via buf.MergeBytes.
func BenchmarkVMessAEADChunkWrite(b *testing.B) {
	key16 := make([]byte, 16)
	key32 := make([]byte, 32)
	iv := make([]byte, 16)

	for _, size := range []int{8192, 65536} {
		size := size
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i)
		}

		b.Run(fmt.Sprintf("AES128GCM/%dB", size), func(b *testing.B) {
			aead := xcrypto.NewAesGcm(key16)
			auth := &xcrypto.AEADAuthenticator{
				AEAD:                    aead,
				NonceGenerator:          vmessencoding.GenerateChunkNonce(iv, uint32(aead.NonceSize())),
				AdditionalDataGenerator: xcrypto.GenerateEmptyBytes(),
			}
			writer := xcrypto.NewAuthenticationWriter(auth, xcrypto.PlainChunkSizeParser{}, io.Discard, protocol.TransferTypeStream, nil)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				mb := buf.MergeBytes(nil, payload)
				if err := writer.WriteMultiBuffer(mb); err != nil {
					b.Fatal(err)
				}
			}
		})

		b.Run(fmt.Sprintf("ChaCha20Poly1305/%dB", size), func(b *testing.B) {
			aead, err := chacha20poly1305.New(key32)
			if err != nil {
				b.Fatal(err)
			}
			auth := &xcrypto.AEADAuthenticator{
				AEAD:                    aead,
				NonceGenerator:          vmessencoding.GenerateChunkNonce(iv, uint32(aead.NonceSize())),
				AdditionalDataGenerator: xcrypto.GenerateEmptyBytes(),
			}
			writer := xcrypto.NewAuthenticationWriter(auth, xcrypto.PlainChunkSizeParser{}, io.Discard, protocol.TransferTypeStream, nil)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				mb := buf.MergeBytes(nil, payload)
				if err := writer.WriteMultiBuffer(mb); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVMessAuthHelpers(b *testing.B) {
	payload := make([]byte, 64)
	b.Run("Authenticate64B", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchSink = int(vmessencoding.Authenticate(payload))
		}
	})
	b.Run("GenerateChacha20Poly1305Key", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchSink = len(vmessencoding.GenerateChacha20Poly1305Key(payload[:16]))
		}
	})
	b.Run("ShakeSizeParserRoundTrip", func(b *testing.B) {
		p := vmessencoding.NewShakeSizeParser(payload[:16])
		sizeBytes := make([]byte, 2)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			enc := p.Encode(uint16(8192), sizeBytes)
			n, err := p.Decode(enc)
			if err != nil {
				b.Fatal(err)
			}
			benchSink = int(n)
		}
	})
}
