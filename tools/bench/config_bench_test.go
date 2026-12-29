package bench

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
)

// benchConfigJSON is a representative, self-contained Xray config: logging,
// stats/policy, DNS, two local inbounds, three outbounds (including a VLESS
// outbound with TLS stream settings) and routing rules with domain/ip/port
// conditions. It never opens sockets during Build.
const benchConfigJSON = `{
  "log": {"loglevel": "warning"},
  "stats": {},
  "policy": {
    "levels": {
      "0": {"handshake": 4, "connIdle": 300, "uplinkOnly": 2, "downlinkOnly": 2}
    }
  },
  "dns": {
    "servers": ["1.1.1.1", "8.8.8.8"],
    "queryStrategy": "UseIP"
  },
  "inbounds": [
    {
      "tag": "socks-in",
      "listen": "127.0.0.1",
      "port": 1080,
      "protocol": "socks",
      "settings": {"auth": "noauth", "udp": true}
    },
    {
      "tag": "http-in",
      "listen": "127.0.0.1",
      "port": 8080,
      "protocol": "http",
      "settings": {}
    }
  ],
  "outbounds": [
    {"tag": "direct", "protocol": "freedom", "settings": {}},
    {
      "tag": "vless-out",
      "protocol": "vless",
      "settings": {
        "address": "example.com",
        "port": 443,
        "id": "11111111-1111-4111-8111-111111111111",
        "encryption": "none"
      },
      "streamSettings": {"network": "tcp", "security": "tls"}
    }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "inboundTag": ["http-in"],
        "domain": ["domain:example.com", "full:api.example.org", "keyword:cdn"],
        "outboundTag": "direct"
      },
      {
        "type": "field",
        "ip": ["10.0.0.0/8", "192.168.0.0/16"],
        "outboundTag": "direct"
      },
      {
        "type": "field",
        "port": "443",
        "network": "tcp",
        "outboundTag": "vless-out"
      }
    ]
  }
}`

// BenchmarkConfigLoadJSON measures the full JSON -> conf.Config -> protobuf
// core.Config path used by `xray run -c config.json`.
func BenchmarkConfigLoadJSON(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cfg, err := core.LoadConfig("json", strings.NewReader(benchConfigJSON))
		if err != nil {
			b.Fatal(err)
		}
		_ = cfg
	}
}

// BenchmarkConfigDecodeJSON measures only the JSON/comment-stripping decode
// into the infra/conf model (without Build post-processing/migrations).
func BenchmarkConfigDecodeJSON(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cfg, err := serial.DecodeJSONConfig(strings.NewReader(benchConfigJSON))
		if err != nil {
			b.Fatal(err)
		}
		_ = cfg
	}
}
