package internet

import (
	"testing"
	"time"
)

func TestHrayTCPKeepAlive(t *testing.T) {
	for _, sockopt := range []*SocketConfig{nil, {}} {
		keepAlive, config, err := hrayTCPKeepAlive(sockopt)
		if err != nil || keepAlive != 0 || !config.Enable ||
			config.Idle != 120*time.Second || config.Interval != 60*time.Second || config.Count != -1 {
			t.Fatalf("default keepalive: %v %#v %v", keepAlive, config, err)
		}
	}
	for _, sockopt := range []*SocketConfig{
		{TcpKeepAliveIdle: -1},
		{TcpKeepAliveIdle: -1, TcpKeepAliveInterval: -1},
	} {
		keepAlive, config, err := hrayTCPKeepAlive(sockopt)
		if err != nil || keepAlive >= 0 || config.Enable {
			t.Fatalf("negative keepalive must be disabled: %v %#v %v", keepAlive, config, err)
		}
	}

	keepAlive, config, err := hrayTCPKeepAlive(&SocketConfig{TcpKeepAliveIdle: 90})
	if err != nil || keepAlive != 0 || !config.Enable ||
		config.Idle != 90*time.Second || config.Interval != 45*time.Second || config.Count != -1 {
		t.Fatalf("explicit idle: %v %#v %v", keepAlive, config, err)
	}
	_, config, err = hrayTCPKeepAlive(&SocketConfig{TcpKeepAliveIdle: 90, TcpKeepAliveInterval: 20})
	if err != nil || !config.Enable || config.Idle != 90*time.Second || config.Interval != 20*time.Second {
		t.Fatalf("explicit pair: %#v %v", config, err)
	}
	if _, _, err = hrayTCPKeepAlive(&SocketConfig{TcpKeepAliveIdle: -1, TcpKeepAliveInterval: 30}); err == nil {
		t.Fatal("mixed disable and interval must fail")
	}
}
