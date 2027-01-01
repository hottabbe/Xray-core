package xrcprobe

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
)

const fixtureUUIDHex = "000102030405060708090a0b0c0d0e0f"

type vectorFile struct {
	Schema     string   `json:"schema"`
	UUIDHex    string   `json:"uuid_hex"`
	OfferIDHex string   `json:"offer_id_hex"`
	Vectors    []vector `json:"vectors"`
}

type vector struct {
	Name        string `json:"name"`
	Direction   string `json:"direction"`
	HeaderHex   string `json:"header_hex"`
	PayloadHex  string `json:"payload_hex"`
	Description string `json:"description"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	s = strings.ReplaceAll(s, " ", "")
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex fixture %q: %v", s, err)
	}
	return b
}

func newFixtureValidator(t *testing.T) (*vless.MemoryValidator, *protocol.MemoryUser, []byte) {
	t.Helper()
	idBytes := mustHex(t, fixtureUUIDHex)
	uid, err := uuid.ParseBytes(idBytes)
	if err != nil {
		t.Fatalf("parse fixture UUID: %v", err)
	}
	account, err := (&vless.Account{Id: uid.String()}).AsAccount()
	if err != nil {
		t.Fatalf("create VLESS account: %v", err)
	}
	user := &protocol.MemoryUser{
		Email:   "xrcprobe@example.invalid",
		Account: account,
	}
	validator := vless.NewMemoryValidator(context.Background())
	if err := validator.Add(user); err != nil {
		t.Fatalf("add fixture user: %v", err)
	}
	return validator, user, idBytes
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../../tests/testdata/xrc_v1_vectors.json")
	if err != nil {
		t.Fatalf("read shared vector file: %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse shared vector file: %v", err)
	}
	if vf.Schema != "xrc-v1-vless-vectors-v1" || len(vf.Vectors) == 0 {
		t.Fatalf("unexpected vector file schema=%q vectors=%d", vf.Schema, len(vf.Vectors))
	}
	return vf
}

func decodeRequest(t *testing.T, validator vless.Validator, idBytes []byte, header, payload []byte) (*protocol.RequestHeader, *encoding.Addons, []byte) {
	t.Helper()
	wire := append(append([]byte{}, header...), payload...)
	reader := bytes.NewReader(wire)
	id, req, addons, isfb, err := encoding.DecodeRequestHeader(false, nil, reader, validator)
	if err != nil {
		t.Fatalf("DecodeRequestHeader failed: %v", err)
	}
	if isfb {
		t.Fatal("DecodeRequestHeader unexpectedly reported first-buffer path")
	}
	if !bytes.Equal(id, idBytes) {
		t.Fatalf("decoded UUID = %x, want %x", id, idBytes)
	}
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read remaining request payload: %v", err)
	}
	return req, addons, rest
}

func decodeResponse(t *testing.T, header, payload []byte) (*encoding.Addons, []byte) {
	t.Helper()
	wire := append(append([]byte{}, header...), payload...)
	reader := bytes.NewReader(wire)
	request := &protocol.RequestHeader{Version: encoding.Version}
	addons, err := encoding.DecodeResponseHeader(reader, request)
	if err != nil {
		t.Fatalf("DecodeResponseHeader failed: %v", err)
	}
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read remaining response payload: %v", err)
	}
	return addons, rest
}

func assertUnknownContains(t *testing.T, addons *encoding.Addons, wantHex string) {
	t.Helper()
	unknown := addons.ProtoReflect().GetUnknown()
	want := mustHex(t, wantHex)
	if !bytes.Contains(unknown, want) {
		t.Fatalf("unknown protobuf bytes %x do not contain %x", []byte(unknown), want)
	}
}

func TestLegacyEncodeHasZeroAddonsLength(t *testing.T) {
	_, user, _ := newFixtureValidator(t)

	// Mux request does not carry address bytes on the wire.
	req := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    user,
		Command: protocol.RequestCommandMux,
	}
	var out bytes.Buffer
	if err := encoding.EncodeRequestHeader(&out, req, &encoding.Addons{}); err != nil {
		t.Fatalf("EncodeRequestHeader: %v", err)
	}
	got := out.Bytes()
	// Byte numbers here are 0-based: [17] is the 18th byte (Addons length), [18] is command.
	if len(got) != 19 || got[0] != 0x00 || got[17] != 0x00 || got[18] != 0x03 {
		t.Fatalf("legacy Mux header = %x, want 00|<uuid16>|00|03", got)
	}
	if !bytes.Equal(got[1:17], mustHex(t, fixtureUUIDHex)) {
		t.Fatalf("UUID bytes = %x", got[1:17])
	}
	if bytes.Contains(got, mustHex(t, "8ab518")) {
		t.Fatalf("legacy encoder unexpectedly emitted field 50001 marker: %x", got)
	}

	// Legacy TCP domain request: version, UUID, addons length 0, cmd 01, port 443, domain type/len/name.
	tcpReq := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    user,
		Command: protocol.RequestCommandTCP,
		Address: xnet.DomainAddress("example.com"),
		Port:    443,
	}
	out.Reset()
	if err := encoding.EncodeRequestHeader(&out, tcpReq, &encoding.Addons{}); err != nil {
		t.Fatalf("EncodeRequestHeader TCP: %v", err)
	}
	wantTCP := "00" + fixtureUUIDHex + "00" + "01" + "01bb" + "02" + "0b" + hex.EncodeToString([]byte("example.com"))
	if got := hex.EncodeToString(out.Bytes()); got != wantTCP {
		t.Fatalf("legacy TCP header = %s, want %s", got, wantTCP)
	}

	// Legacy response: version 00 + addons length 00, no marker.
	out.Reset()
	if err := encoding.EncodeResponseHeader(&out, &protocol.RequestHeader{Version: encoding.Version}, &encoding.Addons{}); err != nil {
		t.Fatalf("EncodeResponseHeader: %v", err)
	}
	if got := out.Bytes(); !bytes.Equal(got, []byte{0x00, 0x00}) {
		t.Fatalf("legacy response = %x, want 0000", got)
	}
}

func TestEncodeWithEmptyFlowNeverAddsMarker(t *testing.T) {
	_, user, _ := newFixtureValidator(t)
	req := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    user,
		Command: protocol.RequestCommandMux,
	}

	// Even if Seed is populated, Go's EncodeHeaderAddons only serializes protobuf when Flow == xtls-rprx-vision.
	for _, addons := range []*encoding.Addons{
		{},
		{Seed: []byte{1, 2, 3, 4}},
	} {
		var out bytes.Buffer
		if err := encoding.EncodeRequestHeader(&out, req, addons); err != nil {
			t.Fatalf("EncodeRequestHeader: %v", err)
		}
		if letter := out.Bytes()[17]; letter != 0 {
			t.Fatalf("addons length = %d, want 0 for Flow=%q", letter, addons.Flow)
		}
		if bytes.Contains(out.Bytes(), mustHex(t, "8ab518")) {
			t.Fatalf("marker added with empty Flow: %x", out.Bytes())
		}

		out.Reset()
		if err := encoding.EncodeResponseHeader(&out, req, addons); err != nil {
			t.Fatalf("EncodeResponseHeader: %v", err)
		}
		if got := out.Bytes(); !bytes.Equal(got, []byte{0x00, 0x00}) {
			t.Fatalf("response with empty Flow = %x, want 0000", got)
		}
	}

	// Flow=xtls-rprx-vision uses the existing legacy protobuf encoding (field 1) and still no field 50001.
	var out bytes.Buffer
	vision := &encoding.Addons{Flow: vless.XRV}
	if err := encoding.EncodeRequestHeader(&out, req, vision); err != nil {
		t.Fatalf("EncodeRequestHeader vision: %v", err)
	}
	wantPrefix := "00" + fixtureUUIDHex + "12" + "0a10" + hex.EncodeToString([]byte(vless.XRV)) + "03"
	if got := hex.EncodeToString(out.Bytes()); got != wantPrefix {
		t.Fatalf("vision request = %s, want %s", got, wantPrefix)
	}
	if bytes.Contains(out.Bytes(), mustHex(t, "8ab518")) {
		t.Fatalf("vision encoder unexpectedly emitted field 50001 marker: %x", out.Bytes())
	}
}

func TestDecodeRequestWithUnknownField50001Vectors(t *testing.T) {
	validator, _, idBytes := newFixtureValidator(t)
	vf := loadVectors(t)

	type expectation struct {
		command protocol.RequestCommand
		domain  string
		port    uint16
		flow    string
		seedHex string
		marker  string
	}
	expected := map[string]expectation{
		"request_mux_legacy": {
			command: protocol.RequestCommandMux,
			domain:  "v1.mux.cool",
		},
		"request_mux_offer_mux_limit": {
			command: protocol.RequestCommandMux,
			domain:  "v1.mux.cool",
			marker:  "8ab518",
		},
		"request_mux_offer_all": {
			command: protocol.RequestCommandMux,
			domain:  "v1.mux.cool",
			marker:  "8ab518",
		},
		"request_tcp_domain_offer_mux_limit": {
			command: protocol.RequestCommandTCP,
			domain:  "example.com",
			port:    443,
			marker:  "8ab518",
		},
		"request_tcp_ipv4_offer_mux_limit": {
			command: protocol.RequestCommandTCP,
			domain:  "", // checked as IP below
			port:    443,
			marker:  "8ab518",
		},
		"request_tcp_ipv6_offer_mux_limit": {
			command: protocol.RequestCommandTCP,
			domain:  "", // checked as IP below
			port:    443,
			marker:  "8ab518",
		},
		"request_mux_vision_seed_offer_mux_limit": {
			command: protocol.RequestCommandMux,
			domain:  "v1.mux.cool",
			flow:    vless.XRV,
			seedHex: "01020304",
			marker:  "8ab518",
		},
	}

	seen := 0
	for _, vec := range vf.Vectors {
		if vec.Direction != "request" {
			continue
		}
		exp, ok := expected[vec.Name]
		if !ok {
			t.Fatalf("no Go expectation for request vector %q", vec.Name)
		}
		seen++
		header := mustHex(t, vec.HeaderHex)
		payload := mustHex(t, vec.PayloadHex)
		req, addons, rest := decodeRequest(t, validator, idBytes, header, payload)
		if req.Version != encoding.Version {
			t.Fatalf("%s: version = %d", vec.Name, req.Version)
		}
		if req.Command != exp.command {
			t.Fatalf("%s: command = %v, want %v", vec.Name, req.Command, exp.command)
		}
		if req.Port.Value() != exp.port {
			t.Fatalf("%s: port = %d, want %d", vec.Name, req.Port.Value(), exp.port)
		}
		if exp.domain != "" {
			if req.Address == nil || req.Address.Domain() != exp.domain {
				t.Fatalf("%s: address = %v, want domain %q", vec.Name, req.Address, exp.domain)
			}
		} else if vec.Name == "request_tcp_ipv4_offer_mux_limit" {
			if req.Address == nil || req.Address.String() != "192.0.2.1" {
				t.Fatalf("%s: address = %v, want 192.0.2.1", vec.Name, req.Address)
			}
		} else if vec.Name == "request_tcp_ipv6_offer_mux_limit" {
			if req.Address == nil || req.Address.String() != "[2001:db8::1]" {
				t.Fatalf("%s: address = %v, want [2001:db8::1]", vec.Name, req.Address)
			}
		}
		if addons.Flow != exp.flow {
			t.Fatalf("%s: Flow = %q, want %q", vec.Name, addons.Flow, exp.flow)
		}
		if got := hex.EncodeToString(addons.Seed); got != exp.seedHex {
			t.Fatalf("%s: Seed = %s, want %s", vec.Name, got, exp.seedHex)
		}
		if !bytes.Equal(rest, payload) {
			t.Fatalf("%s: remaining payload = %x, want %x", vec.Name, rest, payload)
		}
		if exp.marker != "" {
			assertUnknownContains(t, addons, exp.marker)
		}
	}
	if seen != len(expected) {
		t.Fatalf("decoded %d request vectors, want %d", seen, len(expected))
	}
}

func TestDecodeResponseWithUnknownField50001Vectors(t *testing.T) {
	vf := loadVectors(t)

	type expectation struct {
		flow    string
		seedHex string
		marker  string
		unknown string
	}
	expected := map[string]expectation{
		"response_legacy_empty": {
			flow: "",
		},
		"response_accept_mux_limit": {
			marker: "8ab518",
		},
		"response_accept_all": {
			marker: "8ab518",
		},
		"response_accept_partial_0x09": {
			marker: "8ab518",
		},
		"response_unknown_only_field3": {
			unknown: "1a01ff",
		},
		// Documents actual Go behavior: DecodeResponseHeader accepts known Flow/Seed too.
		// Rust's stricter policy must reject these even when a valid unknown field is present.
		"response_flow_seed_with_accept_mux_limit": {
			flow:    vless.XRV,
			seedHex: "01020304",
			marker:  "8ab518",
		},
	}

	seen := 0
	for _, vec := range vf.Vectors {
		if vec.Direction != "response" {
			continue
		}
		exp, ok := expected[vec.Name]
		if !ok {
			t.Fatalf("no Go expectation for response vector %q", vec.Name)
		}
		seen++
		header := mustHex(t, vec.HeaderHex)
		payload := mustHex(t, vec.PayloadHex)
		addons, rest := decodeResponse(t, header, payload)
		if addons.Flow != exp.flow {
			t.Fatalf("%s: Flow = %q, want %q", vec.Name, addons.Flow, exp.flow)
		}
		if got := hex.EncodeToString(addons.Seed); got != exp.seedHex {
			t.Fatalf("%s: Seed = %s, want %s", vec.Name, got, exp.seedHex)
		}
		if !bytes.Equal(rest, payload) {
			t.Fatalf("%s: remaining payload = %x, want %x", vec.Name, rest, payload)
		}
		if exp.marker != "" {
			assertUnknownContains(t, addons, exp.marker)
		}
		if exp.unknown != "" {
			assertUnknownContains(t, addons, exp.unknown)
		}
	}
	if seen != len(expected) {
		t.Fatalf("decoded %d response vectors, want %d", seen, len(expected))
	}
}

func TestInvalidProtobufStillReturnsError(t *testing.T) {
	validator, _, _ := newFixtureValidator(t)

	cases := []struct {
		name string
		wire string // addons length byte followed by addons protobuf bytes
	}{
		{"truncated_outer_addons", "03 8a b5"},
		{"truncated_varint_key", "01 8a"},
		{"truncated_flow_string", "03 0a 10 41"},
		{"truncated_field_50001_length", "06 8a b5 18 05 00 01"},
		{"truncated_field_50001_varint", "03 88 b5 18"},
		{"truncated_field_50001_fixed64", "05 89 b5 18 01 02"},
		{"reserved_wire_type_6", "04 8e b5 18 00"},
		{"reserved_wire_type_7", "04 8f b5 18 00"},
		{"zero_field_number", "01 00"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire := mustHex(t, tc.wire)
			addons, err := encoding.DecodeHeaderAddons(buf.New(), bytes.NewReader(wire))
			if err == nil {
				t.Fatalf("DecodeHeaderAddons(%x) returned no error, addons=%+v", wire, addons)
			}
		})
	}

	// The same malformed outer/addons bytes must fail through both production request and response decoders.
	t.Run("request_path", func(t *testing.T) {
		wire := append([]byte{0x00}, mustHex(t, fixtureUUIDHex)...)
		wire = append(wire, mustHex(t, "03 8a b5")...)
		_, _, _, _, err := encoding.DecodeRequestHeader(false, nil, bytes.NewReader(wire), validator)
		if err == nil {
			t.Fatal("DecodeRequestHeader accepted truncated addons")
		}
	})
	t.Run("response_path", func(t *testing.T) {
		wire := mustHex(t, "00 03 8a b5")
		_, err := encoding.DecodeResponseHeader(bytes.NewReader(wire), &protocol.RequestHeader{Version: encoding.Version})
		if err == nil {
			t.Fatal("DecodeResponseHeader accepted truncated addons")
		}
	})
	t.Run("response_version_mismatch", func(t *testing.T) {
		_, err := encoding.DecodeResponseHeader(bytes.NewReader([]byte{0x01, 0x00}), &protocol.RequestHeader{Version: encoding.Version})
		if err == nil {
			t.Fatal("DecodeResponseHeader accepted version 1 for version 0 request")
		}
	})
}

func TestUnknownFieldWireTypesBehavior(t *testing.T) {
	// Go's proto.Unmarshal accepts structurally valid unknown fields of all normal wire types
	// (including non-length-delimited ones) and preserves them in the unknown field set.
	accepted := []struct {
		name string
		wire string // addons length byte + protobuf bytes
		tag  string
	}{
		{"wire_type_0_varint", "04 88 b5 18 2a", "88b518"},
		{"wire_type_1_fixed64", "0b 89 b5 18 01 02 03 04 05 06 07 08", "89b518"},
		{"wire_type_5_fixed32", "07 8d b5 18 01 02 03 04", "8db518"},
	}
	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			wire := mustHex(t, tc.wire)
			addons, err := encoding.DecodeHeaderAddons(buf.New(), bytes.NewReader(wire))
			if err != nil {
				t.Fatalf("DecodeHeaderAddons(%x) failed: %v", wire, err)
			}
			if addons.Flow != "" || len(addons.Seed) != 0 {
				t.Fatalf("known fields modified: Flow=%q Seed=%x", addons.Flow, addons.Seed)
			}
			assertUnknownContains(t, addons, tc.tag)
		})
	}

	// A valid length-delimited field 50001 with an arbitrary payload (no XRC! magic) is still
	// valid protobuf and is ignored by Go's VLESS Addons decoder.
	t.Run("wire_type_2_arbitrary_payload", func(t *testing.T) {
		addons, err := encoding.DecodeHeaderAddons(buf.New(), bytes.NewReader(mustHex(t, "05 8a b5 18 01 ff")))
		if err != nil {
			t.Fatalf("DecodeHeaderAddons failed: %v", err)
		}
		if addons.Flow != "" || len(addons.Seed) != 0 {
			t.Fatalf("known fields modified: Flow=%q Seed=%x", addons.Flow, addons.Seed)
		}
		assertUnknownContains(t, addons, "8ab518")
	})
}
