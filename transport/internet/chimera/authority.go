package chimera

import (
	"net"
	"strings"
)

func splitAuthority(value string) (host, port string, hasPort bool) {
	if value == "" {
		return "", "", false
	}
	if h, p, err := net.SplitHostPort(value); err == nil {
		return h, p, true
	}
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		return value[1 : len(value)-1], "", false
	}
	return value, "", false
}

func normalizedHost(value string) string {
	return strings.TrimSuffix(strings.ToLower(value), ".")
}

func validHTTPHost(requestHost, configHost string) bool {
	if configHost == "" {
		return true
	}
	requestName, _, _ := splitAuthority(requestHost)
	configName, configPort, configHasPort := splitAuthority(configHost)
	if requestName == "" || configName == "" {
		return false
	}
	if normalizedHost(requestName) != normalizedHost(configName) {
		return false
	}
	if configHasPort {
		_, requestPort, requestHasPort := splitAuthority(requestHost)
		if requestHasPort && requestPort != configPort {
			return false
		}
	}
	return true
}
