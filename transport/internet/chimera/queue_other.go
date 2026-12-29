//go:build !linux

package chimera

import "net"

func setNotSentLowat(net.Conn, int) {}
