package tun

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

func TestHrayICMPPortUnreachable(t *testing.T) {
	l := newLink()
	got := make(chan []byte, 1)
	l.out = func(packet []byte) { got <- packet }
	s := newTestStack(t, l, func(net.Conn, net.Destination) {
		t.Error("rejected UDP/443 must not be dispatched")
	})
	s.rejectUdp443 = true

	src := [4]byte{10, 0, 0, 2}
	dst := [4]byte{149, 154, 167, 35}
	payload := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	pkt := make([]byte, ipv4HeaderSize+udpHeaderSize+len(payload))
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	pkt[8] = 64
	pkt[9] = protoUDP
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[20:], 12345)
	binary.BigEndian.PutUint16(pkt[22:], 443)
	binary.BigEndian.PutUint16(pkt[24:], uint16(udpHeaderSize+len(payload)))
	copy(pkt[28:], payload)
	l.in <- pkt

	select {
	case out := <-got:
		if out[0]>>4 != 4 || out[9] != protoICMPv4 {
			t.Fatalf("unexpected outer packet: % x", out[:20])
		}
		if got, want := [4]byte(out[12:16]), dst; got != want {
			t.Fatalf("icmp source = %v, want %v", got, want)
		}
		if got, want := [4]byte(out[16:20]), src; got != want {
			t.Fatalf("icmp destination = %v, want %v", got, want)
		}
		msg := out[ipv4HeaderSize:]
		if msg[0] != 3 || msg[1] != 3 {
			t.Fatalf("icmp type/code = %d/%d, want 3/3", msg[0], msg[1])
		}
		if checksum(sum(msg, 0)) != 0 {
			t.Fatal("bad icmp checksum")
		}
		quoted := msg[8:]
		if got, want := [4]byte(quoted[12:16]), src; got != want {
			t.Fatalf("quoted source = %v, want %v", got, want)
		}
		if got, want := [4]byte(quoted[16:20]), dst; got != want {
			t.Fatalf("quoted destination = %v, want %v", got, want)
		}
	case <-time.After(time.Second):
		t.Fatal("no ICMP response")
	}
}
