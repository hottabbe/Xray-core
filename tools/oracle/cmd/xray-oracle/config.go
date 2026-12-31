package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/go-cmp/cmp"
)

const corpusDir = "testdata/configs"

type configCase struct {
	File     string `json:"file"`
	Format   string `json:"format"`
	Expected string `json:"expected"`
	Notes    string `json:"notes"`
}

type commandResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

type configGolden struct {
	File       string          `json:"file"`
	Test       commandResult   `json:"test"`
	Dump       commandResult   `json:"dump"`
	MergedJSON json.RawMessage `json:"merged_json,omitempty"`
}

func readCorpus(root string) ([]configCase, error) {
	path := filepath.Join(root, corpusDir, "manifest.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var corpus []configCase
	if err := json.Unmarshal(data, &corpus); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(corpus) == 0 {
		return nil, fmt.Errorf("%s: empty corpus", path)
	}
	slices.SortFunc(corpus, func(a, b configCase) int { return strings.Compare(a.File, b.File) })
	for i, entry := range corpus {
		format := strings.TrimPrefix(filepath.Ext(entry.File), ".")
		if format == "yml" {
			format = "yaml"
		}
		if !filepath.IsLocal(entry.File) || filepath.ToSlash(filepath.Clean(entry.File)) != entry.File ||
			entry.Format != format || !slices.Contains([]string{"json", "jsonc", "yaml", "toml"}, format) ||
			(entry.Expected != "pass" && entry.Expected != "fail") || strings.TrimSpace(entry.Notes) == "" {
			return nil, fmt.Errorf("%s: invalid entry %+v", path, entry)
		}
		if i > 0 && corpus[i-1].File == entry.File {
			return nil, fmt.Errorf("%s: duplicate case %q", path, entry.File)
		}
		info, err := os.Stat(filepath.Join(root, corpusDir, entry.File))
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%s: %q is not a regular file", path, entry.File)
		}
	}
	return corpus, nil
}

type unexpectedConfig struct {
	File   string
	Want   string
	Result commandResult
}

func (e *unexpectedConfig) Error() string {
	return fmt.Sprintf("%s: manifest expects %s; got exit %d\n%s\n%s",
		e.File, e.Want, e.Result.ExitCode, e.Result.Stdout, e.Result.Stderr)
}

func captureConfigs(root string, corpus []configCase, binary string) ([]configGolden, error) {
	configs := make([]configGolden, 0, len(corpus))
	for _, entry := range corpus {
		golden, err := captureReference(root, binary, entry, "-config")
		if err != nil {
			return nil, err
		}
		configs = append(configs, golden)
	}
	return configs, nil
}

func captureCase(root, binary, file, option string) (configGolden, error) {
	test, err := runConfig(root, binary, file, "-test", option)
	if err != nil {
		return configGolden{}, err
	}
	dump, err := runConfig(root, binary, file, "-dump", option)
	if err != nil {
		return configGolden{}, err
	}
	result := configGolden{File: file, Test: test, Dump: dump}
	if dump.ExitCode == 0 {
		// Keep malformed stdout verbatim so an invalid candidate dump is a
		// mismatch, even if its exit code and diagnostics match the reference.
		if data, err := canonicalDump(dump.Stdout); err == nil {
			result.MergedJSON = data
			result.Dump.Stdout = ""
		}
	}
	return result, nil
}

func captureReference(root, binary string, entry configCase, option string) (configGolden, error) {
	golden, err := captureCase(root, binary, entry.File, option)
	if err != nil {
		return golden, err
	}
	if err := checkReferenceTest(entry, golden.Test); err != nil {
		return golden, err
	}
	switch dump := golden.Dump; dump.ExitCode {
	case 0:
		if golden.MergedJSON == nil {
			return golden, fmt.Errorf("%s: -dump produced invalid JSON object: %q", entry.File, dump.Stdout)
		}
	case 23:
		if dump.Stderr == "" || entry.Expected == "pass" {
			return golden, fmt.Errorf("%s: unexpected -dump failure: %+v", entry.File, dump)
		}
	default:
		return golden, fmt.Errorf("%s: unsupported -dump result: %+v", entry.File, dump)
	}
	return golden, nil
}

func canonicalDump(stdout string) (json.RawMessage, error) {
	decoder := json.NewDecoder(strings.NewReader(stdout))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil || object == nil || !json.Valid([]byte(stdout)) {
		return nil, errors.New("expected a single JSON object")
	}
	return json.Marshal(object)
}

func checkReferenceTest(entry configCase, result commandResult) error {
	if (entry.Expected == "pass" && result.ExitCode == 0 && slices.Contains(strings.Split(result.Stdout, "\n"), "Configuration OK.")) ||
		(entry.Expected == "fail" && result.ExitCode == 23 && strings.Contains(result.Stdout, "Failed to start:")) {
		return nil
	}
	return &unexpectedConfig{File: entry.File, Want: entry.Expected, Result: result}
}

func runConfig(root, binary, file, mode, option string) (commandResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "run", mode, option, corpusDir+"/"+file)
	cmd.WaitDelay = time.Second // Also bound the wait for inherited output pipes.
	cmd.Dir = root
	for _, value := range cmd.Environ() {
		name, _, _ := strings.Cut(value, "=")
		name = strings.ToLower(name)
		if !strings.HasPrefix(name, "xray.") && !strings.HasPrefix(name, "xray_") &&
			name != "godebug" && name != "gotraceback" {
			cmd.Env = append(cmd.Env, value)
		}
	}
	cmd.Env = append(cmd.Env, "LC_ALL=C", "TZ=UTC", "XRAY_LOCATION_ASSET="+filepath.Join(root, corpusDir, "fixtures"))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	result := commandResult{
		Stdout: normalizeOutput(stdout.String(), root),
		Stderr: normalizeOutput(stderr.String(), root),
	}
	if err != nil {
		var exit *exec.ExitError
		if ctx.Err() == nil && errors.As(err, &exit) && exit.ExitCode() >= 0 {
			result.ExitCode = exit.ExitCode()
			return result, nil
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return result, fmt.Errorf("%s %s: unsupported invocation of %s: %w", file, mode, binary, err)
	}
	if mode == "-dump" {
		result.Stdout = stdout.String()
	}
	return result, nil
}

var (
	versionBanner = regexp.MustCompile(`^Xray [0-9][^ ]* \(Xray, Penetrates Everything\.\) .+ \(go[^ ]+ [^ ]+\)$`)
	logTimestamp  = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}(?:\.\d+)? +`)
	// These specific messages come from the asynchronous logger and may be dropped
	// when run -test exits. Keep other diagnostics, including all validation errors.
	optionalLog = regexp.MustCompile(`^(?:\[Info\] infra/conf/serial: Reading config: &\{Name:.* Format:[a-z]+\}|\[Warning\] proxy/wireguard: Using built-in TCP/IP stack|\[Warning\] common/errors: The feature (?:WebSocket transport|gRPC transport|VMess|Trojan|Shadowsocks) \(.* is deprecated, not recommended for using and might be removed\..*)$`)
)

// This exact HTTPUpgrade deprecation is also emitted asynchronously. Don't
// discard other warnings about the same transport (notably header errors).
const upgradeDeprecation = "[Warning] common/errors: The feature HTTPUpgrade transport (with ALPN http/1.1, etc.) is deprecated, not recommended for using and might be removed. Please migrate to XHTTP H2 & H3 as soon as possible."

func normalizeOutput(output, root string) string {
	output = strings.ReplaceAll(output, "\r\n", "\n")
	lines := strings.Split(output, "\n")
	if len(lines) >= 2 && versionBanner.MatchString(lines[0]) && lines[1] == "A unified platform for anti-censorship." {
		lines = lines[2:]
	}
	normalized := make([]string, 0, len(lines))
	for _, line := range lines {
		line = logTimestamp.ReplaceAllString(line, "")
		if optionalLog.MatchString(line) || line == upgradeDeprecation {
			continue
		}
		// Relative config arguments are preferred; canonicalize diagnostics that
		// use an absolute path under the repository.
		line = strings.ReplaceAll(line, root+string(filepath.Separator), "")
		normalized = append(normalized, line)
	}
	return strings.Trim(strings.Join(normalized, "\n"), "\n")
}

func diffCorpus(root string, corpus []configCase, goName, candidateName string) int {
	reference, err := executable(goName)
	if err != nil {
		return reportError(err)
	}
	candidate, err := executable(candidateName)
	if err != nil {
		return reportError(err)
	}
	mismatches := 0
	asText := cmp.Transformer("JSON", func(data json.RawMessage) string { return string(data) })
	for _, entry := range corpus {
		want, err := captureReference(root, reference, entry, "-c")
		if err != nil {
			return reportError(err)
		}
		got, err := captureCase(root, candidate, entry.File, "-c")
		if err != nil {
			return reportError(err)
		}
		if diff := cmp.Diff(want, got, asText); diff != "" {
			mismatches++
			fmt.Printf("%s (%s): mismatch (-Go +candidate)\n%s", entry.File, entry.Format, diff)
		}
	}
	fmt.Printf("diff: %d configs, %d matches, %d mismatches\n", len(corpus), len(corpus)-mismatches, mismatches)
	if mismatches > 0 {
		return 1
	}
	return 0
}
