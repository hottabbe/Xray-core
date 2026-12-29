//go:build linux

package outbound

import (
	"net"
	"strconv"
	"syscall"

	"github.com/xtls/xray-core/proxy"
	"golang.org/x/sys/unix"
)

// hrayTCPInfo describes the outer protected socket at close. Android builds
// satisfy the linux build tag, so this covers both host tests and the AAR.
func hrayTCPInfo(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	raw, _, _ := proxy.UnwrapRawConn(conn)
	sc, ok := raw.(syscall.Conn)
	if !ok {
		return ""
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return ""
	}
	var info *unix.TCPInfo
	var infoErr error
	if err := rc.Control(func(fd uintptr) {
		info, infoErr = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
	}); err != nil || infoErr != nil || info == nil {
		return ""
	}
	// TCP_INFO reports RTT in microseconds and delivery rate in bytes/s.
	return " rtt_us=" + strconv.FormatUint(uint64(info.Rtt), 10) +
		" rttvar_us=" + strconv.FormatUint(uint64(info.Rttvar), 10) +
		" min_rtt_us=" + strconv.FormatUint(uint64(info.Min_rtt), 10) +
		" retrans=" + strconv.FormatUint(uint64(info.Total_retrans), 10) +
		" retrans_bytes=" + strconv.FormatUint(info.Bytes_retrans, 10) +
		" lost=" + strconv.FormatUint(uint64(info.Lost), 10) +
		" cwnd=" + strconv.FormatUint(uint64(info.Snd_cwnd), 10) +
		" mss=" + strconv.FormatUint(uint64(info.Snd_mss), 10) +
		" delivery_bps=" + strconv.FormatUint(info.Delivery_rate, 10)
}
