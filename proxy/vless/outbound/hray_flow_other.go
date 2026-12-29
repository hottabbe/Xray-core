//go:build !linux

package outbound

import "net"

func hrayTCPInfo(conn net.Conn) string { return "" }
