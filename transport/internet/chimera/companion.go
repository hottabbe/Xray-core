package chimera

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"
	chimerah2 "golang.org/x/net/http2/chimera"
)

const (
	companionHeader   = "Chimera-Companion"
	companionVersion  = 1
	companionInterval = 29 * time.Second
	companionTimeout  = 10 * time.Second
)

// Independently dial the same verified destination. Only the TLS dialer
// (including its ticket budget) is shared, never an HTTP/2 connection.
// On failure wait a whole interval; user streams never observe the error.
func runCompanion(ctx context.Context, tr *chimerah2.Transport, token string) {
	for ctx.Err() == nil {
		dialCtx, cancel := context.WithTimeout(ctx, companionTimeout)
		conn, err := tr.DialTLSContext(dialCtx, "tcp", "", tr.TLSClientConfig)
		cancel()
		if err == nil {
			keepCompanion(ctx, conn, tr, token)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(companionInterval):
		}
	}
}

func keepCompanion(ctx context.Context, conn net.Conn, tr *chimerah2.Transport, token string) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var export exporter
	var legacy *chimerah2.ClientConn
	if token != "" {
		c, ok := conn.(*utls.UConn)
		if !ok {
			return
		}
		state := c.ConnectionState()
		if !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "" {
			return
		}
		export = state.ExportKeyingMaterial
	} else {
		// Older relays only understand HTTP/2. Keep PING off the data
		// sockets too, without opening a POST or using a VLESS identity.
		if err := conn.SetDeadline(time.Now().Add(companionTimeout)); err != nil {
			return
		}
		h2 := &chimerah2.Transport{Route12: tr.Route12, MaxHeaderListSize: tr.MaxHeaderListSize}
		var err error
		legacy, err = h2.NewClientConn(conn)
		if err != nil {
			return
		}
		defer legacy.Close()
	}
	ticker := time.NewTicker(companionInterval)
	defer ticker.Stop()
	for round := uint64(1); ctx.Err() == nil; round++ {
		if err := conn.SetDeadline(time.Now().Add(companionTimeout)); err != nil {
			return
		}
		if legacy != nil {
			if err := legacy.Ping(ctx); err != nil {
				return
			}
		} else if err := exchangeCompanion(conn, export, token, round); err != nil {
			return
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type exporter func(label string, context []byte, length int) ([]byte, error)

// RFC 8446 §7.5: derive a client proof and a separate server receipt from
// this TLS connection, the configured bearer, the round and a fresh challenge.
// These values are only used inside authenticated TLS, never as TLS keys.
func companionProof(export exporter, token string, round uint64, challenge []byte) ([]byte, error) {
	context := binary.BigEndian.AppendUint64(nil, round)
	context = append(context, challenge...)
	context = append(context, token...)
	return export("EXPORTER-Hray-Chimera-Companion-v1", context, 16+10)
}

// TLS 1.3 adds 5 bytes of record header, 1 content type and a 16-byte
// authentication tag. One Write per message yields 46 and 32 bytes.
func exchangeCompanion(conn net.Conn, export exporter, token string, round uint64) error {
	var request [24]byte
	request[0] = companionVersion
	rand.Read(request[1:8])
	proof, err := companionProof(export, token, round, request[:8])
	if err != nil {
		return err
	}
	copy(request[8:], proof[:16])
	if _, err := conn.Write(request[:]); err != nil {
		return err
	}
	var receipt [10]byte
	if _, err := io.ReadFull(conn, receipt[:]); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(receipt[:], proof[16:]) != 1 {
		return errors.New("chimera: invalid companion receipt")
	}
	return nil
}

func serveCompanion(conn *tls.Conn, token string) {
	state := conn.ConnectionState()
	var request [24]byte
	request[0] = companionVersion
	next := request[1:] // the listener consumed only the first version byte
	for round := uint64(1); ; round++ {
		// Keep the initial header deadline until the first proof succeeds.
		if _, err := io.ReadFull(conn, next); err != nil || request[0] != companionVersion {
			return
		}
		proof, err := companionProof(state.ExportKeyingMaterial, token, round, request[:8])
		if err != nil || subtle.ConstantTimeCompare(request[8:], proof[:16]) != 1 {
			return
		}
		if err := conn.SetWriteDeadline(time.Now().Add(companionTimeout)); err != nil {
			return
		}
		if _, err := conn.Write(proof[16:]); err != nil {
			return
		}
		if err := conn.SetReadDeadline(time.Now().Add(2 * companionInterval)); err != nil {
			return
		}
		next = request[:]
	}
}
