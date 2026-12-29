package chimera

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	gotls "crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"github.com/xtls/xray-core/common/errors"
)

const (
	route12Version          = 1
	route12BucketSeconds    = 30
	route12DirectFullResume = "full-or-resume"
	route12DirectResumeOnly = "resume-only"
	// RouteTLS13Full uses a dedicated TLS socket, not an HTTPS virtual host.
	RouteTLS13Full      = "tls13-full"
	route12OfferBrowser = "browser"
	route12OfferNoTLS13 = "no-1.3-offer"
)

var route12MACLabel = []byte("Hray/route12/v1\x00")

type route12Plan struct {
	sni        string
	verifyName string
	key        []byte
	pins       [][32]byte
	offer      string
	direct     string
}

func validateRoute12SNI(value string) error {
	if len(value) == 0 || len(value) > 253 {
		return errors.New("chimera: route12.sni must be a DNS name")
	}
	if strings.ContainsAny(value, " \t\r\n\x00/:*") || strings.HasSuffix(value, ".") {
		return errors.New("chimera: invalid route12.sni")
	}
	if net.ParseIP(value) != nil {
		return errors.New("chimera: route12.sni must not be an IP address")
	}
	labels := strings.Split(value, ".")
	allNumeric := true
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("chimera: invalid route12.sni")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return errors.New("chimera: invalid route12.sni")
			}
			if c < '0' || c > '9' {
				allNumeric = false
			}
		}
	}
	if allNumeric {
		return errors.New("chimera: route12.sni must not be an IP address")
	}
	return nil
}

func decodeRoute12Bytes32(value string) ([]byte, error) {
	if value == "" {
		return nil, errors.New("chimera: empty route12 key")
	}
	if len(value) == 64 {
		if decoded, err := hex.DecodeString(value); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	for _, encoding := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding,
	} {
		if decoded, err := encoding.DecodeString(value); err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	return nil, errors.New("chimera: route12 value must encode 32 bytes")
}

func decodeRoute12Pins(values []string) ([][32]byte, error) {
	pins := make([][32]byte, 0, len(values))
	for _, value := range values {
		decoded, err := decodeRoute12Bytes32(value)
		if err != nil {
			return nil, errors.New("chimera: invalid route12 SPKI pin").Base(err)
		}
		var pin [32]byte
		copy(pin[:], decoded)
		pins = append(pins, pin)
	}
	return pins, nil
}

func validateRoute12(config *Route12) error {
	if config == nil {
		return nil
	}
	if config.Version != route12Version {
		return errors.New("chimera: unsupported route12 version")
	}
	if err := validateRoute12SNI(config.Sni); err != nil {
		return err
	}
	if _, err := decodeRoute12Bytes32(config.Key); err != nil {
		return errors.New("chimera: invalid route12.key").Base(err)
	}
	if _, err := decodeRoute12Pins(config.SpkiSha256); err != nil {
		return err
	}
	switch config.Direct {
	case "", route12DirectFullResume, RouteTLS13Full:
		if config.BootstrapPort != 0 || config.TicketMaxUses != 0 || config.TicketMaxAgeSeconds != 0 {
			return errors.New("chimera: bootstrap and ticket limits require resume-only")
		}
	case route12DirectResumeOnly:
		if config.BootstrapPort == 0 || config.BootstrapPort > 65535 {
			return errors.New("chimera: resume-only requires bootstrapPort in 1..65535")
		}
		if config.TicketMaxUses > 1_000_000 || config.TicketMaxAgeSeconds > 604800 {
			return errors.New("chimera: invalid route12 ticket limits")
		}
	default:
		return errors.New("chimera: unsupported route12.direct")
	}
	if config.Direct == RouteTLS13Full && config.Offer != "" {
		return errors.New("chimera: tls13-full does not take a TLS 1.2 offer")
	}
	switch config.Offer {
	case "", route12OfferBrowser, route12OfferNoTLS13:
	default:
		return errors.New("chimera: unsupported route12.offer")
	}
	return nil
}

// CheckRoute12Identity binds the clear SNI and the verified DNS name to
// the HTTP host in single-name profiles. An omitted host inherits serverName.
func CheckRoute12Identity(sni, serverName, authority string, resumeOnly, enabled bool) error {
	if resumeOnly && !enabled {
		return errors.New("chimera: resume-only requires enableSessionResumption")
	}
	if !strings.EqualFold(sni, serverName) {
		return errors.New("chimera: route12.sni must match tlsSettings.serverName")
	}
	if authority != "" && !strings.EqualFold(sni, authority) {
		host, port, err := net.SplitHostPort(authority)
		n, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || n == 0 || !strings.EqualFold(sni, host) || authority[0] == '[' {
			return errors.New("chimera: route12.sni must match HTTP host")
		}
	}
	return nil
}

func parseRoute12Plan(config *Route12, verifyName string) (*route12Plan, error) {
	if err := validateRoute12(config); err != nil {
		return nil, err
	}
	if config == nil {
		return nil, nil
	}
	if (config.RequireSameName || config.Direct == route12DirectResumeOnly || config.Direct == RouteTLS13Full) && !strings.EqualFold(config.Sni, verifyName) {
		return nil, errors.New("chimera: effective TLS name does not match route12.sni")
	}
	verifyName = strings.TrimSuffix(verifyName, ".")
	if verifyName == "" || verifyName == "*" || strings.ContainsAny(verifyName, "* \t\r\n\x00") {
		return nil, errors.New("chimera: route12 requires an exact verified server name")
	}
	key, err := decodeRoute12Bytes32(config.Key)
	if err != nil {
		return nil, err
	}
	pins, err := decodeRoute12Pins(config.SpkiSha256)
	if err != nil {
		return nil, err
	}
	plan := &route12Plan{
		sni:        config.Sni,
		verifyName: verifyName,
		key:        key,
		pins:       pins,
		offer:      config.Offer,
		direct:     config.Direct,
	}
	if plan.offer == "" && plan.direct != RouteTLS13Full {
		plan.offer = route12OfferBrowser
	}
	if plan.direct == "" {
		plan.direct = route12DirectFullResume
	}
	return plan, nil
}

// route12ZeroSessionID returns a copy of one exact TLS Handshake ClientHello
// message with its 32-byte SessionID value cleared. The handshake message
// header and all extensions remain part of the MAC input.
func route12ZeroSessionID(raw []byte) ([]byte, error) {
	if len(raw) < 71 || raw[0] != 1 {
		return nil, errors.New("chimera: route12 ClientHello has no handshake header")
	}
	messageLen := 4 + int(raw[1])<<16 + int(raw[2])<<8 + int(raw[3])
	if messageLen != len(raw) || raw[38] != 32 {
		return nil, errors.New("chimera: route12 requires a 32-byte SessionID")
	}
	cleared := bytes.Clone(raw)
	clear(cleared[39:71])
	return cleared, nil
}

func route12Tag(key []byte, bucket int64, clearedHello []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(route12MACLabel)
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(bucket)))
	h.Write(clearedHello)
	return h.Sum(nil)
}

func route12SignClientHello(client *utls.UConn, key []byte, now time.Time) ([]byte, error) {
	if client == nil || client.HandshakeState.Hello == nil {
		return nil, errors.New("chimera: route12 ClientHello was not built")
	}
	hello := client.HandshakeState.Hello
	cleared, err := route12ZeroSessionID(hello.Raw)
	if err != nil {
		return nil, err
	}
	tag := route12Tag(key, now.Unix()/route12BucketSeconds, cleared)
	hello.SessionId = tag
	copy(cleared[39:71], tag)
	if err := client.MarshalClientHello(); err != nil {
		return nil, errors.New("chimera: failed to marshal route12 ClientHello").Base(err)
	}
	if !bytes.Equal(cleared, hello.Raw) {
		return nil, errors.New("chimera: route12 ClientHello changed outside SessionID")
	}
	return bytes.Clone(hello.Raw), nil
}

func route12HelloSpec() *utls.ClientHelloSpec {
	return &utls.ClientHelloSpec{
		TLSVersMin: utls.VersionTLS12,
		TLSVersMax: utls.VersionTLS12,
		CipherSuites: []uint16{
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		Extensions: []utls.TLSExtension{
			&utls.SNIExtension{},
			&utls.ExtendedMasterSecretExtension{},
			&utls.RenegotiationInfoExtension{Renegotiation: utls.RenegotiateNever},
			&utls.SupportedCurvesExtension{Curves: []utls.CurveID{utls.X25519, utls.CurveP256}},
			&utls.SupportedPointsExtension{SupportedPoints: []byte{0}},
			&utls.SignatureAlgorithmsExtension{SupportedSignatureAlgorithms: []utls.SignatureScheme{
				utls.PSSWithSHA256, utls.PKCS1WithSHA256, utls.ECDSAWithP256AndSHA256,
			}},
			&utls.SessionTicketExtension{},
			&utls.ALPNExtension{AlpnProtocols: []string{"h2"}},
			&utls.SupportedVersionsExtension{Versions: []uint16{utls.VersionTLS12}},
		},
	}
}

func verifyRoute12Pins(state utls.ConnectionState, pins [][32]byte) error {
	if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return errors.New("chimera: route12 requires standard certificate verification")
	}
	if len(pins) == 0 {
		return nil
	}
	got := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
	for _, pin := range pins {
		if hmac.Equal(got[:], pin[:]) {
			return nil
		}
	}
	return errors.New("chimera: route12 server SPKI pin mismatch")
}

func newRoute12UClient(raw net.Conn, gotlsConfig *gotls.Config, plan *route12Plan, cache utls.ClientSessionCache) (*utls.UConn, error) {
	if gotlsConfig == nil || gotlsConfig.InsecureSkipVerify {
		return nil, errors.New("chimera: route12 requires standard certificate verification")
	}
	if gotlsConfig.KeyLogWriter != nil {
		return nil, errors.New("chimera: route12 does not allow TLS key logging")
	}
	if gotlsConfig.VerifyConnection != nil {
		return nil, errors.New("chimera: route12 does not support a custom VerifyConnection callback")
	}
	if len(gotlsConfig.Certificates) != 0 || gotlsConfig.GetClientCertificate != nil {
		return nil, errors.New("chimera: route12 does not support client certificates")
	}
	nextProtos := gotlsConfig.NextProtos
	if len(nextProtos) == 0 {
		nextProtos = []string{"h2"}
	}
	config := &utls.Config{
		Rand:                       gotlsConfig.Rand,
		RootCAs:                    gotlsConfig.RootCAs,
		NextProtos:                 append([]string(nil), nextProtos...),
		ServerName:                 plan.sni,
		InsecureSkipVerify:         false,
		InsecureServerNameToVerify: plan.verifyName,
		SessionTicketsDisabled:     gotlsConfig.SessionTicketsDisabled,
		VerifyPeerCertificate:      gotlsConfig.VerifyPeerCertificate,
		ClientSessionCache:         cache,
		// The H2 writer already bounds DATA + its header to one 16 KiB
		// plaintext. Avoid splitting initial bulk writes a second time in
		// uTLS. Small writes are still sent immediately.
		DynamicRecordSizingDisabled: true,
	}
	config.VerifyConnection = func(state utls.ConnectionState) error {
		// Check before uTLS can save a session on the wrong protocol.
		if plan.direct == RouteTLS13Full {
			if state.Version != utls.VersionTLS13 || state.NegotiatedProtocol != "" || state.DidResume {
				return errors.New("chimera: expected full TLS 1.3 without ALPN")
			}
			return verifyRoute12Pins(state, plan.pins)
		}
		if state.Version != utls.VersionTLS12 || state.NegotiatedProtocol != "h2" {
			return errors.New("chimera: route12 requires TLS 1.2 and h2")
		}
		if plan.direct == route12DirectResumeOnly && !state.DidResume {
			return errors.New("chimera: route12 direct session was not resumed")
		}
		return verifyRoute12Pins(state, plan.pins)
	}
	var client *utls.UConn
	if plan.direct == RouteTLS13Full {
		// SID-MAC covers the complete ClientHello. TLS 1.3 PSK binders
		// depend on that same SID, so this mode only does full handshakes.
		if !gotlsConfig.SessionTicketsDisabled || cache != nil ||
			gotlsConfig.MinVersion != gotls.VersionTLS13 || gotlsConfig.MaxVersion != gotls.VersionTLS13 {
			return nil, errors.New("chimera: tls13-full requires TLS 1.3 only and no session cache")
		}
		config.NextProtos = nil
		config.MinVersion, config.MaxVersion = utls.VersionTLS13, utls.VersionTLS13
		client = utls.UClient(raw, config, utls.HelloCustom)
		if err := client.ApplyPreset(tunnelHelloSpec()); err != nil {
			return nil, errors.New("chimera: failed to build TLS 1.3 ClientHello").Base(err)
		}
	} else if plan.offer == route12OfferNoTLS13 {
		client = utls.UClient(raw, config, utls.HelloCustom)
		if err := client.ApplyPreset(route12HelloSpec()); err != nil {
			return nil, errors.New("chimera: failed to build no-1.3-offer ClientHello").Base(err)
		}
	} else {
		client = utls.UClient(raw, config, utls.HelloChrome_155)
	}
	if err := client.BuildHandshakeState(); err != nil {
		return nil, errors.New("chimera: failed to build route12 ClientHello").Base(err)
	}
	return client, nil
}

func validateRoute12Handshake(client *utls.UConn, plan *route12Plan) error {
	if client == nil {
		return errors.New("chimera: route12 handshake missing")
	}
	state := client.ConnectionState()
	if plan.direct == RouteTLS13Full {
		if !state.HandshakeComplete || state.Version != gotls.VersionTLS13 || state.NegotiatedProtocol != "" || state.DidResume {
			return errors.New("chimera: invalid TLS 1.3 tunnel handshake")
		}
		return verifyRoute12Pins(state, plan.pins)
	}
	if !state.HandshakeComplete || state.Version != gotls.VersionTLS12 ||
		state.NegotiatedProtocol != "h2" {
		return errors.New("chimera: route12 requires TLS 1.2 and h2, got ",
			gotls.VersionName(state.Version), " alpn ", state.NegotiatedProtocol)
	}
	if err := verifyRoute12Pins(state, plan.pins); err != nil {
		return err
	}
	hello := client.HandshakeState.ServerHello
	if hello == nil || !hello.ExtendedMasterSecret {
		return errors.New("chimera: route12 requires extended master secret")
	}
	if state.DidResume && len(state.PeerCertificates) == 0 {
		return errors.New("chimera: route12 resumption lost verified certificate state")
	}
	return nil
}

func dialRoute12(ctx context.Context, raw net.Conn, gotlsConfig *gotls.Config, config *Route12,
	cache utls.ClientSessionCache) (net.Conn, error) {
	plan, err := parseRoute12Plan(config, gotlsConfig.ServerName)
	if err != nil {
		raw.Close()
		return nil, err
	}
	return route12Handshake(ctx, raw, gotlsConfig, plan, cache, false)
}

func route12Handshake(ctx context.Context, raw net.Conn, gotlsConfig *gotls.Config, plan *route12Plan,
	cache utls.ClientSessionCache, bootstrap bool) (net.Conn, error) {
	client, err := newRoute12UClient(raw, gotlsConfig, plan, cache)
	if err != nil {
		raw.Close()
		return nil, err
	}
	if plan.direct == route12DirectResumeOnly && len(client.HandshakeState.Hello.SessionTicket) == 0 {
		raw.Close()
		return nil, errRoute12NoSession
	}
	if !bootstrap {
		if _, err := route12SignClientHello(client, plan.key, time.Now()); err != nil {
			raw.Close()
			return nil, err
		}
	}
	if err := client.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	if err := validateRoute12Handshake(client, plan); err != nil {
		raw.Close()
		return nil, err
	}
	if plan.direct == RouteTLS13Full {
		if err := expectTunnelGreeting(ctx, client); err != nil {
			raw.Close()
			return nil, err
		}
	}
	return client, nil
}
