package main

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"autoban/internal/appdb"
)

func TestTelemetryShowPrompt(t *testing.T) {
	if telemetryShowPrompt(true, "", "1", "1.0", "", true) {
		t.Fatal("empty version")
	}
	if telemetryShowPrompt(true, "1.0", "1", "1.0", "", true) {
		t.Fatal("already answered")
	}
	if telemetryShowPrompt(true, "1.0", "", "", "1.0", true) {
		t.Fatal("deferred")
	}
	if !telemetryShowPrompt(true, "1.0", "", "", "", true) {
		t.Fatal("should ask")
	}
	if telemetryShowPrompt(true, "1.0", "", "", "", false) {
		t.Fatal("no successful run")
	}
	if !telemetryShowPrompt(true, "1.1", "1", "1.0", "", true) {
		t.Fatal("new version should ask again")
	}
	if telemetryShowPrompt(false, "1.0", "", "", "", true) {
		t.Fatal("stable version must not ask")
	}
}

func TestPackageBeta(t *testing.T) {
	for info, want := range map[string]bool{
		"version=\"1.2.3\"\nbeta=\"yes\"\n": true,
		"version=\"1.2.3\"\nbeta=\"no\"\n":  false,
		"version=\"1.2.3\"\n":               false,
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "INFO"), []byte(info), 0o644); err != nil {
			t.Fatal(err)
		}
		s := &server{target: filepath.Join(dir, "target")}
		if got := s.packageBeta(); got != want {
			t.Fatalf("%q: got %v want %v", info, got, want)
		}
	}
}

func TestTelemetryQueryOmitsUnsetWorks(t *testing.T) {
	f := telemetryFields{UUID: "u", Device: "DS920+", DSM: "7.2", DSMBuild: "1", Version: "1.0.1", Arch: "x86_64"}
	if _, ok := telemetryQuery(f, "")["works"]; ok {
		t.Fatal("unset works must be omitted")
	}
	q := telemetryQuery(f, "0")
	if q.Get("works") != "0" || q.Get("device") != "DS920+" {
		t.Fatal(q.Encode())
	}
	if _, err := url.ParseQuery(q.Encode()); err != nil {
		t.Fatal(err)
	}
}

func TestFileKV(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "INFO")
	if err := os.WriteFile(path, []byte("version=\"1.2.3\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := fileKV(path, "version"); got != "1.2.3" {
		t.Fatalf("got %q", got)
	}
	if fileKV(path, "missing") != "" {
		t.Fatal("missing key")
	}
}

func TestFileKVParseUnquoted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "VERSION")
	data := "majorversion=5\nbuildphase=\"hotfix\"\nbuildnumber=9366\nproductversion=1.3.2\r\nsmallfixnumber = 3\n"
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"productversion": "1.3.2", "buildnumber": "9366", "buildphase": "hotfix",
		"smallfixnumber": "3", "major": "",
	} {
		if got := fileKVParse(path, key); got != want {
			t.Fatalf("%s: got %q want %q", key, got, want)
		}
	}
}

func TestStateAndSuccess(t *testing.T) {
	dir := t.TempDir()
	db, err := appdb.Open(filepath.Join(dir, "app.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ok, err := appdb.HasSuccessfulRun(db)
	if err != nil || ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	if err := appdb.SetState(db, "telemetry_works", "1"); err != nil {
		t.Fatal(err)
	}
	got, err := appdb.GetState(db, "telemetry_works")
	if err != nil || got != "1" {
		t.Fatalf("got %q err %v", got, err)
	}
	if err := appdb.InsertRun(db, appdb.Run{StartedAt: time.Now().Unix(), Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	ok, err = appdb.HasSuccessfulRun(db)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	id, err := newTelemetryUUID()
	if err != nil || !telemetryUUIDRe.MatchString(id) {
		t.Fatalf("uuid %q err %v", id, err)
	}
}

func TestTelemetryAccepted(t *testing.T) {
	if !telemetryOKRe.MatchString(`{"status":"success"}`) {
		t.Fatal("success")
	}
	if !telemetryOKRe.MatchString("{\"status\" : \"success\"}") {
		t.Fatal("spaced")
	}
	if telemetryOKRe.MatchString(`{"status":"error","message":"success"}`) {
		t.Fatal("error body")
	}
}
