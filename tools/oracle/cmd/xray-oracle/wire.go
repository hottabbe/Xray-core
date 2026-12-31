package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	xbase64 "github.com/xtls/xray-core/common/base64"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/crypto"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/common/xudp"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/vless"
	vlessenc "github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	vmessenc "github.com/xtls/xray-core/proxy/vmess/encoding"
)

type vector struct {
	Name   string `json:"name"`
	Input  any    `json:"input"`
	Hex    string `json:"hex"`
	Output any    `json:"output,omitempty"`
}

func wireVectors() ([]vector, error) {
	var vectors []vector
	for _, generate := range []func() ([]vector, error){
		addressVectors, vlessVectors, muxVectors, utilityVectors, vmessChunkVectors,
		visionVectors, hysteriaVectors,
	} {
		batch, err := generate()
		if err != nil {
			return nil, err
		}
		vectors = append(vectors, batch...)
	}
	return vectors, nil
}

func addressVectors() ([]vector, error) {
	socks := protocol.NewAddressParser(
		protocol.AddressFamilyByte(1, net.AddressFamilyIPv4),
		protocol.AddressFamilyByte(3, net.AddressFamilyDomain),
		protocol.AddressFamilyByte(4, net.AddressFamilyIPv6),
	)
	var vectors []vector
	for _, form := range []struct {
		name   string
		parser protocol.AddressSerializer
	}{
		{"socks", socks},
		{"vless-vmess", xudp.AddrParser},
	} {
		for _, address := range []struct {
			name        string
			destination string
		}{
			{"ipv4", "tcp:192.0.2.1:443"},
			{"ipv6", "udp:[2001:db8::1]:53"},
			{"domain", "tcp:entry.example.test:8443"},
			{"mapped-ipv4", "udp:[::ffff:192.0.2.1]:5300"},
		} {
			dest, err := net.ParseDestination(address.destination)
			if err != nil {
				return nil, err
			}
			var encoded bytes.Buffer
			if err := form.parser.WriteAddressPort(&encoded, dest.Address, dest.Port); err != nil {
				return nil, err
			}
			addr, port, err := form.parser.ReadAddressPort(nil, bytes.NewReader(encoded.Bytes()))
			if err != nil {
				return nil, err
			}
			decoded := net.Destination{Network: dest.Network, Address: addr, Port: port}
			vectors = append(vectors, vector{
				Name:  "address/" + form.name + "/" + address.name,
				Input: map[string]any{"destination": address.destination},
				Hex:   hex.EncodeToString(encoded.Bytes()), Output: map[string]any{"destination": decoded.String()},
			})
		}
	}
	return vectors, nil
}

const userID = "7ac4c931-134f-4380-930d-e3b003600b29"

func vlessVectors() ([]vector, error) {
	id, err := uuid.ParseString(userID)
	if err != nil {
		return nil, err
	}
	user := &protocol.MemoryUser{Account: &vless.MemoryAccount{ID: protocol.NewID(id)}}
	var vectors []vector
	for _, request := range []struct {
		name    string
		command protocol.RequestCommand
		target  net.Destination
		flow    string
	}{
		{"tcp-domain", protocol.RequestCommandTCP, net.TCPDestination(net.DomainAddress("entry.test"), 443), vless.XRV},
		{"udp-ipv4", protocol.RequestCommandUDP, net.UDPDestination(net.ParseAddress("192.0.2.53"), 53), ""},
		{"tcp-ipv6", protocol.RequestCommandTCP, net.TCPDestination(net.ParseAddress("2001:db8::1"), 8443), ""},
		{"mux", protocol.RequestCommandMux, net.Destination{}, ""},
		{"mux-vision", protocol.RequestCommandMux, net.Destination{}, vless.XRV},
		{"reverse", protocol.RequestCommandRvs, net.Destination{}, ""},
		{"reverse-vision", protocol.RequestCommandRvs, net.Destination{}, vless.XRV},
	} {
		header := &protocol.RequestHeader{
			Version: vlessenc.Version, User: user, Command: request.command,
			Address: request.target.Address, Port: request.target.Port,
		}
		var encoded bytes.Buffer
		if err := vlessenc.EncodeRequestHeader(&encoded, header, &vlessenc.Addons{Flow: request.flow}); err != nil {
			return nil, err
		}
		input := map[string]any{"version": header.Version, "uuid": userID, "command": header.Command, "flow": request.flow}
		if request.target.IsValid() {
			input["destination"] = request.target.String()
		}
		vectors = append(vectors, vector{Name: "vless/request/" + request.name, Input: input, Hex: hex.EncodeToString(encoded.Bytes())})
	}
	var encoded bytes.Buffer
	response := &protocol.RequestHeader{Version: vlessenc.Version}
	if err := vlessenc.EncodeResponseHeader(&encoded, response, &vlessenc.Addons{}); err != nil {
		return nil, err
	}
	vectors = append(vectors, vector{
		Name: "vless/response/no-addons", Input: map[string]any{"version": response.Version, "flow": ""},
		Hex: hex.EncodeToString(encoded.Bytes()),
	})
	encoded.Reset()
	packets := [][]byte{{0x00, 0x01, 0xff}, []byte("oracle")}
	writer := vlessenc.NewMultiLengthPacketWriter(&buf.BufferToBytesWriter{Writer: &encoded})
	if err := writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(packets[0]), buf.FromBytes(packets[1])}); err != nil {
		return nil, err
	}
	vectors = append(vectors, vector{
		Name: "vless/udp/two-packets", Input: map[string]any{"payloads_hex": []string{hex.EncodeToString(packets[0]), hex.EncodeToString(packets[1])}},
		Hex: hex.EncodeToString(encoded.Bytes()),
	})
	return vectors, nil
}

func visionVectors() ([]vector, error) {
	id, err := uuid.ParseString(userID)
	if err != nil {
		return nil, err
	}
	// Both random ranges are [0,1). Exercise long and short padding without
	// replacing the RNG. Only the first block carries the UUID.
	seed := []uint32{16, 1, 16, 1}
	var vectors []vector
	for _, item := range []struct {
		name    string
		command byte
		payload []byte
	}{
		{"end", proxy.CommandPaddingEnd, []byte("oracle")},
		{"direct", proxy.CommandPaddingDirect, []byte{0x17, 3, 3, 0, 2, 0xab, 0xcd}},
	} {
		user := id.Bytes()
		first := proxy.XtlsPadding(nil, proxy.CommandPaddingContinue, &user, true, context.Background(), seed)
		last := proxy.XtlsPadding(buf.FromBytes(item.payload), item.command, &user, false, context.Background(), seed)
		wire := hex.EncodeToString(first.Bytes()) + hex.EncodeToString(last.Bytes())
		first.Release()
		last.Release()
		vectors = append(vectors, vector{
			Name: "vless/vision/continue-" + item.name,
			Input: map[string]any{
				"uuid": userID, "testseed": seed, "command": item.command, "payload_hex": hex.EncodeToString(item.payload),
			},
			Hex: wire,
		})
	}
	return vectors, nil
}

func hysteriaVectors() ([]vector, error) {
	// Serialize leaves the first four bytes for the transport to fill in.
	// Use a fresh zeroed slice and session 0 (proxy-level datagrams).
	var vectors []vector
	for _, item := range []struct {
		name string
		msg  hysteria.UDPMessage
	}{
		{"ipv6", hysteria.UDPMessage{Addr: "[2001:db8::1]:53", FragCount: 1, Data: []byte{0, 0xff}}},
		{"addr-64", hysteria.UDPMessage{Addr: strings.Repeat("a", 55) + ".test:443", FragCount: 1, Data: []byte("quic")}},
		{"last-fragment", hysteria.UDPMessage{Addr: "192.0.2.1:123", PacketID: 0xabcd, FragID: 2, FragCount: 3, Data: []byte("tail")}},
	} {
		m := item.msg
		wire := make([]byte, m.Size())
		if m.Serialize(wire) != len(wire) {
			return nil, fmt.Errorf("Hysteria %s: unexpected datagram size", item.name)
		}
		got, err := hysteria.ParseUDPMessage(wire)
		if err != nil {
			return nil, err
		}
		if got.SessionID != m.SessionID || got.PacketID != m.PacketID || got.FragID != m.FragID ||
			got.FragCount != m.FragCount || got.Addr != m.Addr || !bytes.Equal(got.Data, m.Data) {
			return nil, fmt.Errorf("Hysteria %s: round trip failed", item.name)
		}
		vectors = append(vectors, vector{
			Name: "hysteria/udp/" + item.name,
			Input: map[string]any{
				"session_id": m.SessionID, "packet_id": m.PacketID, "frag_id": m.FragID, "frag_count": m.FragCount,
				"addr": m.Addr, "payload_hex": hex.EncodeToString(m.Data),
			},
			Hex: hex.EncodeToString(wire),
		})
	}
	return vectors, nil
}

func muxVectors() ([]vector, error) {
	target := net.TCPDestination(net.DomainAddress("entry.test"), 8443)
	var vectors []vector
	for _, item := range []struct {
		name string
		meta multiplex.FrameMetadata
	}{
		{"new", multiplex.FrameMetadata{SessionID: 0x1234, SessionStatus: multiplex.SessionStatusNew, Target: target}},
		{"keep", multiplex.FrameMetadata{SessionID: 0x1234, SessionStatus: multiplex.SessionStatusKeep}},
		{"end", multiplex.FrameMetadata{SessionID: 0x1234, SessionStatus: multiplex.SessionStatusEnd}},
		{"end-error", multiplex.FrameMetadata{SessionID: 0x1234, SessionStatus: multiplex.SessionStatusEnd, Option: multiplex.OptionError}},
		{"keep-alive", multiplex.FrameMetadata{SessionStatus: multiplex.SessionStatusKeepAlive}},
	} {
		b := buf.StackNew()
		err := item.meta.WriteTo(&b)
		encoded := hex.EncodeToString(b.Bytes())
		b.Release()
		if err != nil {
			return nil, err
		}
		input := map[string]any{"session_id": item.meta.SessionID, "status": item.meta.SessionStatus, "option": item.meta.Option}
		if item.meta.Target.IsValid() {
			input["destination"] = item.meta.Target.String()
		}
		vectors = append(vectors, vector{Name: "mux.cool/" + item.name, Input: input, Hex: encoded})
	}

	first := net.UDPDestination(net.DomainAddress("dns.test"), 53)
	second := net.UDPDestination(net.ParseAddress("2001:db8::2"), 5353)
	globalID := [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	var encoded bytes.Buffer
	writer := xudp.NewPacketWriter(&buf.BufferToBytesWriter{Writer: &encoded}, first, globalID)
	for _, item := range []struct {
		name    string
		target  *net.Destination
		payload []byte
	}{
		{"new", &first, []byte{0x01, 0xff}},
		{"keep-with-target", &second, []byte("next")},
		{"keep-without-target", nil, []byte("same")},
	} {
		encoded.Reset()
		packet := buf.FromBytes(item.payload)
		packet.UDP = item.target
		if err := writer.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
			return nil, err
		}
		var meta multiplex.FrameMetadata
		frame := bytes.NewReader(encoded.Bytes())
		if err := meta.Unmarshal(frame, false); err != nil {
			return nil, fmt.Errorf("decode XUDP %s metadata: %w", item.name, err)
		}
		input := map[string]any{"payload_hex": hex.EncodeToString(item.payload)}
		if item.target != nil {
			input["packet_destination"] = item.target.String()
		}
		output := map[string]any{"session_id": meta.SessionID, "status": meta.SessionStatus, "option": meta.Option}
		if meta.Target.IsValid() {
			output["destination"] = meta.Target.String()
		}
		if item.name == "new" {
			input["initial_destination"] = first.String()
			input["global_id_hex"] = hex.EncodeToString(globalID[:])
			output["global_id_hex"] = hex.EncodeToString(meta.GlobalID[:])
		}
		vectors = append(vectors, vector{
			Name: "xudp/" + item.name, Input: input, Hex: hex.EncodeToString(encoded.Bytes()), Output: output,
		})
	}
	return vectors, nil
}

func utilityVectors() ([]vector, error) {
	var vectors []vector
	for _, item := range []struct{ name, input string }{
		{"canonical", "7AC4C931-134F-4380-930D-E3B003600B29"},
		{"compact", "7ac4c931134f4380930de3b003600b29"},
		{"name-v5", "oracle-xray"},
		{"utf8-name-v5", "оракул"},
	} {
		id, err := uuid.ParseString(item.input)
		if err != nil {
			return nil, err
		}
		vectors = append(vectors, vector{
			Name: "uuid/" + item.name, Input: map[string]any{"text": item.input},
			Hex: hex.EncodeToString(id.Bytes()), Output: map[string]any{"uuid": id.String()},
		})
	}
	raw := []byte{0x00, 0xfb, 0xff, 0x0a}
	text, err := xbase64.Encode(raw, false)
	if err != nil {
		return nil, err
	}
	vectors = append(vectors, vector{
		Name: "base64/encode", Input: map[string]any{"payload_hex": hex.EncodeToString(raw)},
		Hex: hex.EncodeToString([]byte(text)), Output: map[string]any{"text": text},
	})
	for _, input := range []struct{ name, text string }{
		{"prefixed", text}, {"bare", text[len(xbase64.Prefix):]},
	} {
		decoded, err := xbase64.Decode(input.text)
		if err != nil {
			return nil, err
		}
		vectors = append(vectors, vector{
			Name: "base64/decode-" + input.name, Input: map[string]any{"text": input.text},
			Hex: hex.EncodeToString(decoded),
		})
	}
	return vectors, nil
}

func vmessChunkVectors() ([]vector, error) {
	iv := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	sizes := []uint16{0, 1, 1024, 8192}
	plain := crypto.PlainChunkSizeParser{}
	mask := vmessenc.NewShakeSizeParser(iv)
	var plainBytes, maskedBytes []byte
	for _, size := range sizes {
		var scratch [2]byte
		plainBytes = append(plainBytes, plain.Encode(size, scratch[:])...)
		maskedBytes = append(maskedBytes, mask.Encode(size, scratch[:])...)
	}
	return []vector{
		{Name: "vmess/chunk-size/plain", Input: map[string]any{"sizes": sizes}, Hex: hex.EncodeToString(plainBytes)},
		{Name: "vmess/chunk-size/shake-mask", Input: map[string]any{"sizes": sizes, "iv_hex": hex.EncodeToString(iv)}, Hex: hex.EncodeToString(maskedBytes)},
	}, nil
}
