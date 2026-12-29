package conf

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xtls/xray-core/transport/internet/chimera"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestHrayChimeraNetworkOptions(t *testing.T) {
	const profile = `{"openTimeoutMs":15000,"reuseTimeoutMs":3000,"tcpNotSentLowat":16384,"breakerPipeline":true,"trafficProfile":"max-feed"}`
	var c ChimeraConfig
	if err := json.Unmarshal([]byte(profile), &c); err != nil {
		t.Fatal(err)
	}
	msg, err := c.Build()
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(*chimera.Config)
	if got.OpenTimeoutMs != 15000 || got.ReuseTimeoutMs != 3000 || got.TcpNotSentLowat != 16384 || !got.BreakerPipeline || got.TrafficProfile != "max-feed" {
		t.Fatalf("profile tuning lost: %v", got)
	}
	for _, invalid := range []string{
		`{"openTimeoutMs":999}`, `{"openTimeoutMs":120001}`, `{"openTimeoutMs":1000,"reuseTimeoutMs":1000}`,
		`{"reuseTimeoutMs":499}`, `{"reuseTimeoutMs":60001}`, `{"tcpNotSentLowat":4095}`,
		`{"tcpNotSentLowat":262145}`, `{"tcpNotSentLowat":-1}`, `{"breakerPipeline":"true"}`,
		`{"trafficProfile":"custom"}`, `{"trafficProfile":1}`, `{"tls13Tunnel":true}`,
	} {
		var bad ChimeraConfig
		if json.Unmarshal([]byte(invalid), &bad) == nil {
			if _, err := bad.Build(); err == nil {
				t.Errorf("accepted %s", invalid)
			}
		}
	}
}

func TestHrayRoute12TLS13Policy(t *testing.T) {
	const profile = `{"network":"chimera","security":"tls",
		"tlsSettings":{"serverName":"entry.test","minVersion":"1.3","maxVersion":"1.3","enableSessionResumption":false},
		"chimeraSettings":{"host":"entry.test","token":"fixture","trafficProfile":"max-chat",
			"route12":{"version":1,"sni":"entry.test","key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","direct":"tls13-full"}}}`
	for _, test := range []string{"valid", "host", "name", "alpn", "fingerprint", "version", "ticket", "token", "listener", "offer", "bootstrap", "log"} {
		t.Run(test, func(t *testing.T) {
			var stream StreamConfig
			if err := json.Unmarshal([]byte(profile), &stream); err != nil {
				t.Fatal(err)
			}
			c, tc := stream.ChimeraSettings, stream.TLSSettings
			switch test {
			case "host":
				c.Host = "other.test"
			case "name":
				tc.ServerName = "other.test"
			case "alpn":
				tc.ALPN = &StringList{"h2"}
			case "fingerprint":
				tc.Fingerprint = "yandex"
			case "version":
				tc.MinVersion = "1.2"
			case "ticket":
				tc.EnableSessionResumption = true
			case "token":
				c.Token = ""
			case "listener":
				c.TLS13Tunnel = true
			case "offer":
				c.Route12.Offer = "browser"
			case "bootstrap":
				c.Route12.BootstrapPort = 8443
			case "log":
				tc.MasterKeyLog = "forbidden"
			}
			built, err := stream.Build()
			if test != "valid" {
				if err == nil {
					t.Fatal("accepted inconsistent TLS 1.3 policy")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			settings, err := built.GetEffectiveSecuritySettings()
			if err != nil {
				t.Fatal(err)
			}
			got := settings.(*xraytls.Config)
			if got.Fingerprint != "" || got.EnableSessionResumption || len(got.NextProtocol) != 0 {
				t.Fatal("unexpected TLS defaults")
			}
		})
	}
}

func TestHrayRoute12ResumePolicy(t *testing.T) {
	network := TransportProtocol("chimera")
	alpn := StringList{"h2"}
	for _, test := range []string{"valid", "wrong-host", "wrong-name", "off", "port", "no-port", "unused-port",
		"age", "count", "tls13", "alpn", "fingerprint", "key-log", "alternate-name", "custom-pin"} {
		t.Run(test, func(t *testing.T) {
			r := &Route12Config{Version: 1, Sni: "entry.test", Key: strings.Repeat("11", 32), Direct: "resume-only",
				BootstrapPort: 8443, TicketMaxUses: 4, TicketMaxAgeSeconds: 300, RequireSameName: true}
			c := &ChimeraConfig{Host: "ENTRY.test:443", Route12: r}
			tc := &TLSConfig{ServerName: "entry.test", Fingerprint: "yandex", MinVersion: "1.2", MaxVersion: "1.2",
				ALPN: &alpn, EnableSessionResumption: true}
			switch test {
			case "wrong-host":
				c.Host = "other.test"
			case "wrong-name":
				tc.ServerName = "other.test"
			case "off":
				tc.EnableSessionResumption = false
			case "port":
				r.BootstrapPort = 65536
			case "no-port":
				r.BootstrapPort = 0
			case "unused-port":
				r.Direct = "full-or-resume"
			case "age":
				r.TicketMaxAgeSeconds = 604801
			case "count":
				r.TicketMaxUses = 1_000_001
			case "tls13":
				tc.MaxVersion = "1.3"
			case "alpn":
				tc.ALPN = &StringList{"h2", "http/1.1"}
			case "fingerprint":
				tc.Fingerprint = "chrome"
			case "key-log":
				tc.MasterKeyLog = "forbidden"
			case "alternate-name":
				tc.VerifyPeerCertByName = "other.test"
			case "custom-pin":
				tc.PinnedPeerCertSha256 = strings.Repeat("12", 32)
			}
			built, err := (&StreamConfig{Network: &network, Security: "tls", TLSSettings: tc, ChimeraSettings: c}).Build()
			if test != "valid" {
				if err == nil {
					t.Fatal("accepted inconsistent policy")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			s, err := built.GetEffectiveTransportSettings()
			if err != nil {
				t.Fatal(err)
			}
			got := s.(*chimera.Config)
			if got.Route12.BootstrapPort != 8443 || got.Route12.TicketMaxUses != 4 ||
				got.Route12.TicketMaxAgeSeconds != 300 || !got.Route12.RequireSameName {
				t.Fatal("lost route12 configuration in protobuf")
			}
		})
	}
}

func TestHrayChimeraConfigBuildsStandaloneTransport(t *testing.T) {
	network := TransportProtocol("chimera")
	alpn := StringList{"h2"}
	built, err := (&StreamConfig{
		Network:  &network,
		Security: "tls",
		TLSSettings: &TLSConfig{
			ServerName:  "relay.example",
			Fingerprint: "yandex",
			MinVersion:  "1.2",
			MaxVersion:  "1.2",
			ALPN:        &alpn,
		},
		ChimeraSettings: &ChimeraConfig{
			Host:         "relay.example",
			Path:         "/api/stream/?edge=1",
			Token:        "secret-token",
			WebRoot:      "/var/www/cover",
			IndexFile:    "index.html",
			NotFoundFile: "404.html",
			ServerHeader: "nginx",
			RedirectUrl:  "https://max.ru/",
		},
	}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if built.ProtocolName != "chimera" {
		t.Fatalf("ProtocolName = %q", built.ProtocolName)
	}
	settings, err := built.GetEffectiveTransportSettings()
	if err != nil {
		t.Fatal(err)
	}
	config, ok := settings.(*chimera.Config)
	if !ok {
		t.Fatalf("transport settings type = %T", settings)
	}
	if config.Host != "relay.example" || config.Path != "/api/stream/?edge=1" || config.Token != "secret-token" {
		t.Fatalf("unexpected Chimera settings: %+v", config)
	}
	if config.WebRoot != "/var/www/cover" || config.IndexFile != "index.html" ||
		config.NotFoundFile != "404.html" || config.ServerHeader != "nginx" || config.RedirectUrl != "https://max.ru/" {
		t.Fatalf("unexpected Chimera server settings: %+v", config)
	}
	tlsSettings, err := built.GetEffectiveSecuritySettings()
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig := tlsSettings.(*xraytls.Config)
	if tlsConfig.Fingerprint != "yandex" {
		t.Fatalf("browser ClientHello was not preserved: fingerprint=%q", tlsConfig.Fingerprint)
	}
	if len(tlsConfig.NextProtocol) != 1 || tlsConfig.NextProtocol[0] != "h2" {
		t.Fatalf("ALPN = %v", tlsConfig.NextProtocol)
	}
}

func TestHrayChimeraRedirectUrlValidation(t *testing.T) {
	for _, value := range []string{"https://max.ru/", "http://example.org/path?q=1"} {
		config := &chimera.Config{RedirectUrl: value}
		if err := config.Validate(); err != nil {
			t.Fatalf("valid redirectUrl %q rejected: %v", value, err)
		}
	}
	for _, value := range []string{"/relative", "javascript:alert(1)", "https://user:pass@example.org/", "https://max.ru/\r\nX-Test: 1"} {
		config := &chimera.Config{RedirectUrl: value}
		if err := config.Validate(); err == nil {
			t.Fatalf("invalid redirectUrl %q accepted", value)
		}
	}
}

func TestHrayChimeraSettingsRequireChimeraNetwork(t *testing.T) {
	network := TransportProtocol("xhttp")
	_, err := (&StreamConfig{
		Network:         &network,
		ChimeraSettings: &ChimeraConfig{Path: "/api/stream/"},
	}).Build()
	if err == nil {
		t.Fatal("chimeraSettings unexpectedly accepted with xhttp network")
	}
}

func TestHrayChimeraRoute12AndModeBuild(t *testing.T) {
	network := TransportProtocol("chimera")
	alpn := StringList{"h2"}
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	pin := "0000000000000000000000000000000000000000000000000000000000000000"
	built, err := (&StreamConfig{
		Network:  &network,
		Security: "tls",
		TLSSettings: &TLSConfig{
			ServerName:  "entry.example",
			Fingerprint: "yandex",
			MinVersion:  "1.2",
			MaxVersion:  "1.2",
			ALPN:        &alpn,
		},
		ChimeraSettings: &ChimeraConfig{
			Host:    "entry.example",
			Path:    "/api/stream/",
			Mode:    "chimera-16kb",
			Token:   "secret-token",
			Route12: &Route12Config{Version: 1, Sni: "max.ru", Key: key, SpkiSha256: []string{pin}, Direct: "full-or-resume", Offer: "browser"},
		},
	}).Build()
	if err != nil {
		t.Fatal(err)
	}
	settings, err := built.GetEffectiveTransportSettings()
	if err != nil {
		t.Fatal(err)
	}
	config := settings.(*chimera.Config)
	if config.Mode != "chimera-16kb" {
		t.Fatalf("mode lost in protobuf: %q", config.Mode)
	}
	if config.Route12 == nil || config.Route12.Version != 1 || config.Route12.Sni != "max.ru" ||
		config.Route12.Key != key || len(config.Route12.SpkiSha256) != 1 || config.Route12.SpkiSha256[0] != pin ||
		config.Route12.Direct != "full-or-resume" || config.Route12.Offer != "browser" {
		t.Fatalf("unexpected route12 settings: %+v", config.Route12)
	}
	for _, route := range []*Route12Config{
		{Version: 2, Sni: "max.ru", Key: key},
		{Version: 1, Sni: "155.212.204.5", Key: key},
		{Version: 1, Sni: "max.ru", Key: "short"},
		{Version: 1, Sni: "max.ru", Key: key, Direct: "resume-only"},
		{Version: 1, Sni: "max.ru", Key: key, Offer: "tls13"},
		{Version: 1, Sni: "max.ru", Key: key, SpkiSha256: []string{"bad"}},
	} {
		_, err := (&StreamConfig{
			Network:  &network,
			Security: "tls",
			TLSSettings: &TLSConfig{
				ServerName: "entry.example", Fingerprint: "yandex", MinVersion: "1.2", MaxVersion: "1.2", ALPN: &alpn,
			},
			ChimeraSettings: &ChimeraConfig{Host: "entry.example", Path: "/api/stream/", Route12: route},
		}).Build()
		if err == nil {
			t.Fatalf("invalid route12 accepted: %+v", route)
		}
	}
}
