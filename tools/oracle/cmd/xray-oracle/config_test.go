package main

import (
	"strings"
	"testing"
)

func TestNormalizeOutput(t *testing.T) {
	raw := strings.Join([]string{
		"Xray 26.12.22 (Xray, Penetrates Everything.) cfae032-dirty (go1.27.3 linux/amd64)",
		"A unified platform for anti-censorship.",
		"2026/12/29 01:02:03.123456 [Info] infra/conf/serial: Reading config: &{Name:/checkout/testdata/configs/bad.json Format:json}",
		"2026/12/29 01:02:03.123457 [Warning] proxy/wireguard: Using built-in TCP/IP stack",
		"2026/12/29 01:02:03.123458 [Warning] unexpected warning",
		"Failed to start: /checkout/testdata/configs/bad.json: line 3 char 4",
		"",
	}, "\r\n")
	want := "[Warning] unexpected warning\nFailed to start: testdata/configs/bad.json: line 3 char 4"
	if got := normalizeOutput(raw, "/checkout"); got != want {
		t.Fatalf("normalized output:\n got %q\nwant %q", got, want)
	}
}
