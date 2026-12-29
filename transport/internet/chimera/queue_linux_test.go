package chimera

import (
	"net"
	"net/http"
	"runtime"
	"syscall"
	"testing"
	"weak"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tls"
	"golang.org/x/sys/unix"
)

func TestHrayStreamQueue(t *testing.T) {
	dest, settings := testH2Relay(t, func(w http.ResponseWriter, r *http.Request) {})
	defer runtime.KeepAlive(settings)
	cfg := settings.ProtocolSettings.(*Config)
	cfg.TcpNotSentLowat = 16384
	tc, err := strictTLSConfig(settings)
	if err != nil {
		t.Fatal(err)
	}
	tr := newTransport(dest, cfg, weak.Make(settings), tc, tc.GetTLSConfig(tls.WithDestination(dest)))
	conn, err := tr.DialTLSContext(t.Context(), "tcp", dest.NetAddr(), tr.TLSClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	socket := internet.UnwrapTcpMask(conn.(interface{ NetConn() net.Conn }).NetConn())
	fd, err := socket.(syscall.Conn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var lowat int
	if e := fd.Control(func(s uintptr) {
		lowat, err = unix.GetsockoptInt(int(s), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
	}); e != nil {
		t.Fatal(e)
	}
	if err == unix.ENOPROTOOPT {
		t.Skip("TCP_NOTSENT_LOWAT unavailable")
	}
	if err != nil || lowat != int(cfg.TcpNotSentLowat) {
		t.Fatalf("TCP_NOTSENT_LOWAT: %d %v", lowat, err)
	}
}
