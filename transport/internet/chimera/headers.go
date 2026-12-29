package chimera

import (
	"net/http"
	"strings"
)

// Defaults mirror the measured Yandex Browser 26.12.1.118 Android request.
// A server profile may override any of them through chimeraSettings.headers.
const (
	yandexUserAgent  = "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.8078.118 YaBrowser/26.12.1.118.00 Mobile Safari/537.36"
	yandexChUa       = `"Chromium";v="156", "Not)A;Brand";v="24", "YaBrowser";v="26"`
	yandexChUaMobile = "?1"
	yandexChPlatform = `"Android"`
	yandexLanguages  = "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7"
	yandexEncoding   = "gzip, deflate, br, zstd, sdch"
)

func applyRequestHeaders(req *http.Request, cfg *Config) {
	header := cfg.RequestHeaders()
	customUserAgent := len(header.Values("User-Agent")) > 0
	if !customUserAgent {
		header.Set("User-Agent", yandexUserAgent)
		if len(header.Values("Sec-CH-UA")) == 0 {
			header.Set("Sec-CH-UA", yandexChUa)
		}
		if len(header.Values("Sec-CH-UA-Mobile")) == 0 {
			header.Set("Sec-CH-UA-Mobile", yandexChUaMobile)
		}
		if len(header.Values("Sec-CH-UA-Platform")) == 0 {
			header.Set("Sec-CH-UA-Platform", yandexChPlatform)
		}
	}
	if header.Get("Accept") == "" {
		header.Set("Accept", "*/*")
	}
	if header.Get("Accept-Language") == "" {
		header.Set("Accept-Language", yandexLanguages)
	}
	if header.Get("Accept-Encoding") == "" {
		header.Set("Accept-Encoding", yandexEncoding)
	}
	if header.Get("Content-Type") == "" {
		header.Set("Content-Type", "application/octet-stream")
	}
	if header.Get("Sec-Fetch-Mode") == "" {
		header.Set("Sec-Fetch-Mode", "cors")
	}
	if header.Get("Sec-Fetch-Dest") == "" {
		header.Set("Sec-Fetch-Dest", "empty")
	}
	if header.Get("Sec-Fetch-Site") == "" {
		header.Set("Sec-Fetch-Site", "same-origin")
	}
	if header.Get("Priority") == "" {
		header.Set("Priority", "u=1, i")
	}
	if header.Get("Cache-Control") == "" {
		header.Set("Cache-Control", "no-cache")
	}
	if header.Get("Pragma") == "" {
		header.Set("Pragma", "no-cache")
	}
	if req.Host != "" {
		origin := "https://" + req.Host
		if header.Get("Origin") == "" {
			header.Set("Origin", origin)
		}
		if header.Get("Referer") == "" {
			header.Set("Referer", origin+"/")
		}
	}
	if cfg.Token != "" {
		header.Set("Authorization", "Bearer "+cfg.Token)
	}
	req.Header = header
}

func authorityHost(authority string) string {
	if host, _, ok := splitAuthority(authority); ok {
		return host
	}
	return strings.Trim(authority, "[]")
}
