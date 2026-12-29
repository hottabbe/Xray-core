package bench

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
	vlessencoding "github.com/xtls/xray-core/proxy/vless/encoding"
)

const benchUUID = "11111111-1111-4111-8111-111111111111"

func newVLESSFixture(b *testing.B, flow string) (*protocol.MemoryUser, *vless.MemoryValidator, *vlessencoding.Addons) {
	b.Helper()
	account, err := (&vless.Account{Id: benchUUID, Flow: flow}).AsAccount()
	if err != nil {
		b.Fatal(err)
	}
	user := &protocol.MemoryUser{
		Email:   "bench@example.com",
		Account: account,
	}
	if mem, ok := account.(*vless.MemoryAccount); ok {
		b.Cleanup(func() {
			if mem.Cancel != nil {
				mem.Cancel()
			}
		})
	}
	validator := vless.NewMemoryValidator(context.Background())
	if err := validator.Add(user); err != nil {
		b.Fatal(err)
	}
	addons := &vlessencoding.Addons{Flow: flow}
	return user, validator, addons
}

func newVLESSRequest(user *protocol.MemoryUser, command protocol.RequestCommand, address net.Address, port net.Port) *protocol.RequestHeader {
	return &protocol.RequestHeader{
		Version: vlessencoding.Version,
		User:    user,
		Command: command,
		Address: address,
		Port:    port,
	}
}

func BenchmarkVLESSRequestHeader(b *testing.B) {
	cases := []struct {
		name    string
		command protocol.RequestCommand
		address net.Address
		port    net.Port
		flow    string
	}{
		{"TCPDomain", protocol.RequestCommandTCP, net.DomainAddress("www.example.com"), 443, ""},
		{"TCPIPv4", protocol.RequestCommandTCP, net.IPAddress([]byte{192, 0, 2, 1}), 443, ""},
		{"UDPDomain", protocol.RequestCommandUDP, net.DomainAddress("dns.example.com"), 53, ""},
		{"TCPDomainVision", protocol.RequestCommandTCP, net.DomainAddress("www.example.com"), 443, vless.XRV},
	}

	for _, tc := range cases {
		tc := tc
		b.Run(tc.name+"/Encode", func(b *testing.B) {
			user, _, addons := newVLESSFixture(b, tc.flow)
			req := newVLESSRequest(user, tc.command, tc.address, tc.port)
			var out bytes.Buffer
			out.Grow(128)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				out.Reset()
				if err := vlessencoding.EncodeRequestHeader(&out, req, addons); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(out.Len()), "hdr-bytes")
		})

		b.Run(tc.name+"/Decode", func(b *testing.B) {
			user, validator, addons := newVLESSFixture(b, tc.flow)
			req := newVLESSRequest(user, tc.command, tc.address, tc.port)
			var out bytes.Buffer
			if err := vlessencoding.EncodeRequestHeader(&out, req, addons); err != nil {
				b.Fatal(err)
			}
			encoded := append([]byte(nil), out.Bytes()...)
			b.ReportAllocs()
			b.SetBytes(int64(len(encoded)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				reader := bytes.NewReader(encoded)
				_, actualReq, actualAddons, _, err := vlessencoding.DecodeRequestHeader(false, nil, reader, validator)
				if err != nil {
					b.Fatal(err)
				}
				if actualReq == nil || actualAddons == nil {
					b.Fatal("nil decoded request")
				}
			}
		})
	}
}

func BenchmarkVLESSResponseHeader(b *testing.B) {
	req := &protocol.RequestHeader{Version: vlessencoding.Version}
	addons := &vlessencoding.Addons{}

	b.Run("Encode", func(b *testing.B) {
		var out bytes.Buffer
		out.Grow(64)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out.Reset()
			if err := vlessencoding.EncodeResponseHeader(&out, req, addons); err != nil {
				b.Fatal(err)
			}
		}
	})

	var encodedBuf bytes.Buffer
	if err := vlessencoding.EncodeResponseHeader(&encodedBuf, req, addons); err != nil {
		b.Fatal(err)
	}
	encoded := append([]byte(nil), encodedBuf.Bytes()...)

	b.Run("Decode", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			reader := bytes.NewReader(encoded)
			decoded, err := vlessencoding.DecodeResponseHeader(reader, req)
			if err != nil || decoded == nil {
				b.Fatal("decode response header failed", err)
			}
		}
	})
}

func BenchmarkVLESSAddons(b *testing.B) {
	cases := []struct {
		name   string
		addons *vlessencoding.Addons
	}{
		{"Empty", &vlessencoding.Addons{}},
		{"Vision", &vlessencoding.Addons{Flow: vless.XRV}},
	}
	for _, tc := range cases {
		tc := tc
		b.Run(tc.name+"/Encode", func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				tmp := buf.StackNew()
				if err := vlessencoding.EncodeHeaderAddons(&tmp, tc.addons); err != nil {
					b.Fatal(err)
				}
				benchSink = int(tmp.Len())
				tmp.Release()
			}
		})

		tmp := buf.StackNew()
		if err := vlessencoding.EncodeHeaderAddons(&tmp, tc.addons); err != nil {
			b.Fatal(err)
		}
		encoded := append([]byte(nil), tmp.Bytes()...)
		tmp.Release()

		b.Run(tc.name+"/Decode", func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				tmp := buf.StackNew()
				reader := bytes.NewReader(encoded)
				decoded, err := vlessencoding.DecodeHeaderAddons(&tmp, reader)
				if err != nil || decoded == nil {
					tmp.Release()
					b.Fatal("decode addons failed", err)
				}
				benchSink = len(decoded.Flow)
				tmp.Release()
			}
		})
	}
}

func BenchmarkVLESSUUID(b *testing.B) {
	b.Run("ParseString", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, err := uuid.ParseString(benchUUID); err != nil {
				b.Fatal(err)
			}
		}
	})
	u, err := uuid.ParseString(benchUUID)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("String", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchSink = len(u.String())
		}
	})
}

func BenchmarkVLESSUDPFraming(b *testing.B) {
	// MultiLengthPacketWriter rejects Buffers with Len()+2 > buf.Size (8192),
	// so use a typical datagram size and the maximum encodable payload size.
	for _, size := range []int{1200, 8190} {
		size := size
		name := fmt.Sprintf("%dB", size)
		payload := make([]byte, size)
		for i := range payload {
			payload[i] = byte(i)
		}

		b.Run("LengthPacketWriter/"+name, func(b *testing.B) {
			w := vlessencoding.NewLengthPacketWriter(io.Discard)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				mb := buf.MergeBytes(nil, payload)
				if err := w.WriteMultiBuffer(mb); err != nil {
					b.Fatal(err)
				}
			}
		})

		b.Run("MultiLengthPacketWriter/"+name, func(b *testing.B) {
			w := vlessencoding.NewMultiLengthPacketWriter(discardMultiBufferWriter{})
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				mb := buf.MergeBytes(nil, payload)
				if err := w.WriteMultiBuffer(mb); err != nil {
					b.Fatal(err)
				}
			}
		})

		var encoded bytes.Buffer
		w := vlessencoding.NewLengthPacketWriter(&encoded)
		if err := w.WriteMultiBuffer(buf.MergeBytes(nil, payload)); err != nil {
			b.Fatal(err)
		}
		wire := append([]byte(nil), encoded.Bytes()...)

		b.Run("LengthPacketReader/"+name, func(b *testing.B) {
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				r := vlessencoding.NewLengthPacketReader(bytes.NewReader(wire))
				mb, err := r.ReadMultiBuffer()
				if err != nil {
					b.Fatal(err)
				}
				benchSink = int(mb.Len())
				buf.ReleaseMulti(mb)
			}
		})
	}
}
