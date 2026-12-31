package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/google/go-cmp/cmp"
	"github.com/xtls/xray-core/common/log"
)

func main() {
	// Keep codec debug logs (e.g. XtlsPadding) out of the oracle's output.
	// Config diagnostics come from independent CLI subprocesses.
	log.ReplaceWithSeverityLogger(log.Severity_Info)
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 || (args[0] != "generate" && args[0] != "verify" && args[0] != "diff") {
		fmt.Fprintln(os.Stderr, "usage: xray-oracle {generate|verify|diff} [-root DIR] [-xray BIN] [GO_BIN CANDIDATE_BIN]")
		return 2
	}
	mode := args[0]
	flags := flag.NewFlagSet(mode, flag.ContinueOnError)
	rootFlag := flags.String("root", "", "repository root (default: search from current directory)")
	binaryFlag := flags.String("xray", defaultBinary(), "reference Xray executable")
	if err := flags.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if (mode == "diff" && flags.NArg() != 2) || (mode != "diff" && flags.NArg() != 0) {
		fmt.Fprintln(os.Stderr, "diff requires two executables; generate and verify take no positional arguments")
		return 2
	}

	root, err := findRoot(*rootFlag)
	if err != nil {
		return reportError(err)
	}
	corpus, err := readCorpus(root)
	if err != nil {
		return reportError(err)
	}
	if mode == "diff" {
		return diffCorpus(root, corpus, flags.Arg(0), flags.Arg(1))
	}
	binary, err := executable(*binaryFlag)
	if err != nil {
		return reportError(err)
	}
	return processGoldens(mode, root, corpus, binary)
}

func reportError(err error) int {
	fmt.Fprintln(os.Stderr, err)
	return 2
}

func findRoot(root string) (string, error) {
	if root != "" {
		return filepath.Abs(root)
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, corpusDir, "manifest.json")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if dir == parent {
			return "", errors.New("cannot find the config manifest; pass -root DIR")
		}
		dir = parent
	}
}

func defaultBinary() string {
	if binary := os.Getenv("XRAY_BIN"); binary != "" {
		return binary
	}
	for _, path := range []string{"/root/tmp/xray-hray", "/root/tmp/xray-oracle"} {
		if _, err := exec.LookPath(path); err == nil {
			return path
		}
	}
	return "xray"
}

func executable(name string) (string, error) {
	// A bare existing filename, including a non-executable one, is treated as a path.
	if _, err := os.Stat(name); err == nil {
		name, err = filepath.Abs(name)
		if err != nil {
			return "", err
		}
	}
	binary, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("unsupported executable %q: %w", name, err)
	}
	return filepath.Abs(binary)
}

func processGoldens(mode, root string, corpus []configCase, binary string) int {
	configs, err := captureConfigs(root, corpus, binary)
	if err != nil {
		var mismatch *unexpectedConfig
		if errors.As(err, &mismatch) {
			fmt.Fprintln(os.Stderr, mismatch)
			return 1
		}
		return reportError(err)
	}
	vectors, err := wireVectors()
	if err != nil {
		return reportError(err)
	}
	status := 0
	for _, golden := range []struct {
		path  string
		value any
	}{
		{"testdata/golden/configs/run.json", configs},
		{"testdata/golden/wire/vectors.json", vectors},
	} {
		path := filepath.Join(root, golden.path)
		data, err := json.MarshalIndent(golden.value, "", "  ")
		if err != nil {
			return reportError(err)
		}
		data = append(data, '\n')
		old, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return reportError(err)
		}
		if bytes.Equal(old, data) {
			continue
		}
		if mode == "verify" {
			fmt.Printf("%s (-golden +current):\n%s", golden.path, cmp.Diff(string(old), string(data)))
			status = 1
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return reportError(err)
		}
		if err := replaceGolden(path, data); err != nil {
			return reportError(err)
		}
		fmt.Printf("Updated %s\n", golden.path)
	}
	passed := 0
	for _, config := range configs {
		if config.Test.ExitCode == 0 {
			passed++
		}
	}
	fmt.Printf("%s: %d configs (%d pass, %d fail), %d wire vectors\n",
		mode, len(configs), passed, len(configs)-passed, len(vectors))
	return status
}

func replaceGolden(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".oracle-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := file.Chmod(0o644); err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}
