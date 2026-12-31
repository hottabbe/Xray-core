package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeOutput(t *testing.T) {
	raw := strings.Join([]string{
		"Xray 26.12.22 (Xray, Penetrates Everything.) cfae032-dirty (go1.27.3 linux/amd64)",
		"A unified platform for anti-censorship.",
		"2026/12/29 01:02:03.123456 [Info] infra/conf/serial: Reading config: &{Name:/checkout/testdata/configs/bad.json Format:json}",
		"2026/12/29 01:02:03.123457 [Warning] proxy/wireguard: Using built-in TCP/IP stack",
		"2026/12/29 01:02:03.123457 " + upgradeDeprecation,
		"[Warning] HTTPUpgrade transport: invalid header",
		"2026/12/29 01:02:03.123458 [Warning] unexpected warning",
		"Failed to start: /checkout/testdata/configs/bad.json: line 3 char 4",
		"",
	}, "\r\n")
	want := "[Warning] HTTPUpgrade transport: invalid header\n[Warning] unexpected warning\nFailed to start: testdata/configs/bad.json: line 3 char 4"
	if got := normalizeOutput(raw, "/checkout"); got != want {
		t.Fatalf("normalized output:\n got %q\nwant %q", got, want)
	}
}

func TestCanonicalDump(t *testing.T) {
	got, err := canonicalDump(` { "b": [3,2,1], "a": {"d":1.0,"c":9007199254740993} } `)
	if err != nil || string(got) != `{"a":{"c":9007199254740993,"d":1.0},"b":[3,2,1]}` {
		t.Fatalf("canonical dump: %s (%v)", got, err)
	}
	for _, invalid := range []string{"", "null", "[]", "{} {}", "{}\nlog"} {
		if _, err := canonicalDump(invalid); err == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
}

func TestDiffIncludesDumpOnBuildFailure(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("requires /bin/sh")
	}
	root := t.TempDir()
	cli := func(name, dump string) string {
		path := filepath.Join(root, name)
		script := `#!/bin/sh
if [ "$2" = "-test" ]; then echo "Failed to start: build"; exit 23; fi
echo '` + dump + `'
`
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	corpus := []configCase{{File: "build.json", Format: "json", Expected: "fail"}}
	ref := cli("reference", `{"a":1,"b":2}`)
	for dump, want := range map[string]int{`{ "b": 2, "a": 1 }`: 0, `{"a":1}`: 1, "null": 1} {
		if got := diffCorpus(root, corpus, ref, cli("candidate", dump)); got != want {
			t.Errorf("dump %q: exit %d, want %d", dump, got, want)
		}
	}
}
