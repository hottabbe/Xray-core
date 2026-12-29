package conf

import (
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet/chimera"
	"google.golang.org/protobuf/proto"
)

// Route12Config is the client-side SID-MAC route selection for Chimera.
// The key is delivered only through an authenticated subscription profile.
type Route12Config struct {
	Version             int      `json:"version"`
	Sni                 string   `json:"sni"`
	Key                 string   `json:"key"`
	SpkiSha256          []string `json:"spkiSha256"`
	Direct              string   `json:"direct"`
	Offer               string   `json:"offer"`
	BootstrapPort       uint32   `json:"bootstrapPort"`
	TicketMaxUses       uint32   `json:"ticketMaxUses"`
	TicketMaxAgeSeconds uint32   `json:"ticketMaxAgeSeconds"`
	RequireSameName     bool     `json:"requireSameName"`
}

// ChimeraConfig is the user-facing JSON for the standalone Chimera transport.
type ChimeraConfig struct {
	Host            string            `json:"host"`
	Path            string            `json:"path"`
	Headers         map[string]string `json:"headers"`
	Token           string            `json:"token"`
	MaxHeaderBytes  int32             `json:"maxHeaderBytes"`
	Mode            string            `json:"mode"`
	WebRoot         string            `json:"webRoot"`
	IndexFile       string            `json:"indexFile"`
	NotFoundFile    string            `json:"notFoundFile"`
	ServerHeader    string            `json:"serverHeader"`
	RedirectUrl     string            `json:"redirectUrl"`
	Route12         *Route12Config    `json:"route12"`
	OpenTimeoutMs   uint32            `json:"openTimeoutMs"`
	ReuseTimeoutMs  uint32            `json:"reuseTimeoutMs"`
	TcpNotSentLowat uint32            `json:"tcpNotSentLowat"`
	BreakerPipeline bool              `json:"breakerPipeline"`
	TrafficProfile  string            `json:"trafficProfile"`
	TLS13Tunnel     bool              `json:"tls13Tunnel"`
}

// Build implements Buildable.
func (c *ChimeraConfig) Build() (proto.Message, error) {
	config := &chimera.Config{
		Host:            c.Host,
		Path:            c.Path,
		Headers:         c.Headers,
		Token:           c.Token,
		MaxHeaderBytes:  c.MaxHeaderBytes,
		Mode:            c.Mode,
		WebRoot:         c.WebRoot,
		IndexFile:       c.IndexFile,
		NotFoundFile:    c.NotFoundFile,
		ServerHeader:    c.ServerHeader,
		RedirectUrl:     c.RedirectUrl,
		OpenTimeoutMs:   c.OpenTimeoutMs,
		ReuseTimeoutMs:  c.ReuseTimeoutMs,
		TcpNotSentLowat: c.TcpNotSentLowat,
		BreakerPipeline: c.BreakerPipeline,
		TrafficProfile:  c.TrafficProfile,
		Tls13Tunnel:     c.TLS13Tunnel,
	}
	if c.Route12 != nil {
		config.Route12 = &chimera.Route12{
			Version:             int32(c.Route12.Version),
			Sni:                 c.Route12.Sni,
			Key:                 c.Route12.Key,
			SpkiSha256:          c.Route12.SpkiSha256,
			Direct:              c.Route12.Direct,
			Offer:               c.Route12.Offer,
			BootstrapPort:       c.Route12.BootstrapPort,
			TicketMaxUses:       c.Route12.TicketMaxUses,
			TicketMaxAgeSeconds: c.Route12.TicketMaxAgeSeconds,
			RequireSameName:     c.Route12.RequireSameName,
		}
	}
	if err := config.Validate(); err != nil {
		return nil, errors.New("Failed to build Chimera config.").Base(err)
	}
	return config, nil
}

func (c *ChimeraConfig) validateTLS(security string, tls *TLSConfig) error {
	r := c.Route12
	if c.TLS13Tunnel || r != nil && r.Direct == chimera.RouteTLS13Full {
		if !strings.EqualFold(security, "tls") || tls == nil || tls.AllowInsecure ||
			tls.MinVersion != "1.3" || tls.MaxVersion != "1.3" || tls.EnableSessionResumption ||
			tls.Fingerprint != "" || (tls.ALPN != nil && len(*tls.ALPN) != 0) ||
			tls.VerifyPeerCertByName != "" || tls.PinnedPeerCertSha256 != "" ||
			tls.ECHConfigList != "" || tls.ECHServerKeys != "" ||
			(tls.MasterKeyLog != "" && tls.MasterKeyLog != "none") {
			return errors.New("chimera: dedicated TLS 1.3 tunnel requires verified, full TLS 1.3 without ALPN or fingerprint")
		}
		if r != nil {
			return chimera.CheckRoute12Identity(r.Sni, tls.ServerName, c.Host, false, false)
		}
		return nil
	}
	if r == nil || (!r.RequireSameName && r.Direct != "resume-only") {
		return nil
	}
	if !strings.EqualFold(security, "tls") || tls == nil || tls.AllowInsecure || tls.MinVersion != "1.2" || tls.MaxVersion != "1.2" {
		return errors.New("chimera: single-name route12 requires verified TLS 1.2")
	}
	if !strings.EqualFold(tls.Fingerprint, "yandex") || tls.ALPN == nil || len(*tls.ALPN) != 1 || (*tls.ALPN)[0] != "h2" {
		return errors.New("chimera: single-name route12 requires fingerprint yandex and ALPN h2")
	}
	// Both generic pinning options put Xray in custom-verification mode.
	// Reject them before dialing; route12 SPKI pins supplement normal PKIX.
	if tls.VerifyPeerCertByName != "" || tls.PinnedPeerCertSha256 != "" || (tls.MasterKeyLog != "" && tls.MasterKeyLog != "none") {
		return errors.New("chimera: single-name route12 requires standard verification without key logging")
	}
	return chimera.CheckRoute12Identity(r.Sni, tls.ServerName, c.Host, r.Direct == "resume-only", tls.EnableSessionResumption)
}
