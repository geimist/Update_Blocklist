package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The reasons of the guard are only in its own log and in the status file.
func TestSupportZipHasLogsOfTheProtection(t *testing.T) {
	e := newHitsEnv(t)
	if err := os.MkdirAll(filepath.Join(e.root, "var/log"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"var/log/autoban.log", "var/log/guard.log", "var/log/counter.log", "run/autoban.status"} {
		e.write(name, "x\n", 0o644)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	if err := e.s.writeSupportZip(zw); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, f := range zr.File {
		have[f.Name] = true
	}
	for _, name := range []string{"app.db", "log/autoban.log", "log/guard.log", "log/counter.log", "autoban.status"} {
		if !have[name] {
			t.Errorf("%s is missing in %v", name, have)
		}
	}
}
