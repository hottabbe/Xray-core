package chimera

import (
	"net"
	"syscall"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// TCP_NOTSENT_LOWAT bounds the unsent part of the shared TCP queue without
// clamping the in-flight window. Kernels and wrappers without support keep
// normal TCP behaviour. Android also builds the linux implementation.
func setNotSentLowat(conn net.Conn, n int) {
	c, ok := internet.UnwrapTcpMask(conn).(syscall.Conn)
	if !ok {
		return
	}
	if raw, err := c.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, n)
		})
	}
}
