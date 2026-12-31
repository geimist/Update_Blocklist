package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"autoban/internal/appdb"
)

func TestProtectionStatus(t *testing.T) {
	kv := func(state, reason string) map[string]string {
		return map[string]string{"state": state, "reason": reason, "rules": "10", "entries": "30", "covered": "20", "cost_us": "55"}
	}
	pend := map[string]string{"nginx_state": "pending", "nginx_deadline": "1200", "nginx_boot": "a"}
	for _, c := range []struct {
		name          string
		state, kv     map[string]string
		uptime        int64
		status, cause string
		remaining     int64
	}{
		{"never used", nil, kv("off", "not_applied"), 1000, "off", "", 0},
		{"turned off by the user", map[string]string{"nginx_state": "off"}, kv("off", "removed"), 1000, "off", "", 0},
		{"turned off by AutoBan", map[string]string{"nginx_state": "off", "nginx_off_reason": "too_slow"}, kv("off", "removed"), 1000, "disabled", "too_slow", 0},
		{"pending", pend, kv("active", "ok"), 1000, "pending", "ok", 200},
		{"pending, time is up", pend, kv("active", "ok"), 1300, "pending", "ok", 0},
		{"pending, after a restart", map[string]string{"nginx_state": "pending", "nginx_deadline": "1200", "nginx_boot": "b"}, kv("off", ""), 1000, "pending", "", 0},
		{"on", map[string]string{"nginx_state": "on"}, kv("active", "ok"), 1000, "active", "ok", 0},
		{"on, after a restart", map[string]string{"nginx_state": "on"}, kv("off", "not_applied"), 60, "starting", "not_applied", 0},
		{"on, paused", map[string]string{"nginx_state": "on"}, kv("off", "autoblock_off"), 1000, "paused", "autoblock_off", 0},
		{"on, stuck", map[string]string{"nginx_state": "on"}, kv("stuck", "autoblock_off"), 1000, "stuck", "autoblock_off", 0},
		{"off, stuck", map[string]string{"nginx_state": "off"}, kv("stuck", "removed"), 1000, "stuck", "removed", 0},
	} {
		p := protectionStatus(c.state, c.kv, c.uptime, "a")
		if p.Status != c.status || p.Reason != c.cause || p.Remaining != c.remaining {
			t.Errorf("%s: got %s/%s/%d want %s/%s/%d", c.name, p.Status, p.Reason, p.Remaining, c.status, c.cause, c.remaining)
		}
		if p.Rules != 10 || p.Entries != 30 || p.Covered != 20 {
			t.Errorf("%s: got %d rules, %d entries, %d covered", c.name, p.Rules, p.Entries, p.Covered)
		}
	}
}

func TestSettingsCannotTurnProtectionOn(t *testing.T) {
	for _, key := range []string{"nginx_state", "nginx_deadline", "nginx_boot"} {
		if _, err := validateSettings(map[string]string{key: "on"}); err == nil {
			t.Errorf("%s was accepted as a setting", key)
		}
	}
}

type protectEnv struct {
	t    *testing.T
	s    *server
	root string
}

func newProtectEnv(t *testing.T) *protectEnv {
	root := t.TempDir()
	e := &protectEnv{t: t, root: root, s: &server{varDir: filepath.Join(root, "var"), target: filepath.Join(root, "target"), helper: filepath.Join(root, "helper")}}
	e.write("target/bin/autoban-guard.sh", "")
	e.write("proc/uptime", "1000.5 1\n")
	e.write("proc/sys/kernel/random/boot_id", "boot-a\n")
	e.write("synoinfo.conf", "autoblock_attempts=\"10\"\n")
	e.write("var/guard.pid", strconv.Itoa(os.Getpid()))
	e.helper("off", "not_applied")
	if err := os.WriteFile(e.s.helper, []byte("#!/bin/sh\nfor a; do v=$a; [ \"$a\" = nginx-lookup ] && break; done\ncase \"$v\" in\nnginx-status) cat "+root+"/status ;;\nnginx-lookup) echo blocked ;;\nnginx-remove) echo x >> "+root+"/removed ;;\nesac\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTOBAN_PROC", filepath.Join(root, "proc"))
	t.Setenv("AUTOBAN_SYNOINFO", filepath.Join(root, "synoinfo.conf"))
	return e
}

func (e *protectEnv) write(name, text string) {
	path := filepath.Join(e.root, name)
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *protectEnv) helper(state, reason string) {
	e.write("status", "state="+state+"\nreason="+reason+"\nrules=10\ncost_us=55\n")
}

func (e *protectEnv) call(method, body, kind string) (int, protection, string) {
	r := httptest.NewRequest(method, "/?action=protection", strings.NewReader(body))
	r.RemoteAddr = "203.0.113.9:1234"
	r.Header.Set("Content-Type", kind)
	w := httptest.NewRecorder()
	e.s.handleProtection(w, r)
	var p protection
	var fail struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &p)
	_ = json.Unmarshal(w.Body.Bytes(), &fail)
	return w.Code, p, fail.Error
}

func (e *protectEnv) post(do string) (int, protection, string) {
	return e.call(http.MethodPost, `{"do":"`+do+`"}`, "application/json")
}

func (e *protectEnv) state(key string) string {
	db, err := e.s.db()
	if err != nil {
		e.t.Fatal(err)
	}
	defer db.Close()
	v, err := appdb.GetState(db, key)
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

func TestProtectionFlow(t *testing.T) {
	// pidAlive compares the name on Linux, so the test process cannot play the guard there
	if _, err := os.Stat("/proc/self/cmdline"); err == nil {
		t.Skip("needs a system without /proc")
	}
	e := newProtectEnv(t)
	if _, p, _ := e.call(http.MethodGet, "", ""); !p.Available || p.Status != "off" || p.ClientState != "blocked" {
		t.Fatalf("start: %+v", p)
	}
	if code, _, msg := e.post("confirm"); code != 409 || msg != "not_pending" {
		t.Fatalf("confirm without turning it on: %d %s", code, msg)
	}
	if code, p, msg := e.post("on"); code != 200 || p.Status != "pending" || p.Remaining != 300 {
		t.Fatalf("on: %d %s %+v", code, msg, p)
	}
	if e.state("nginx_boot") != "boot-a" || e.state("nginx_deadline") != "1300" {
		t.Fatal("deadline or boot id missing")
	}
	if _, err := os.Stat(filepath.Join(e.root, "var/guard.reload")); err != nil {
		t.Fatal("guard was not woken up")
	}
	if code, _, msg := e.post("confirm"); code != 409 || msg != "not_active" {
		t.Fatalf("confirm before the rules are active: %d %s", code, msg)
	}
	e.helper("active", "ok")
	e.write("proc/uptime", "1301.0 1\n")
	if code, _, msg := e.post("confirm"); code != 409 || msg != "not_pending" {
		t.Fatalf("confirm too late: %d %s", code, msg)
	}
	e.write("proc/uptime", "1200.0 1\n")
	if code, p, msg := e.post("confirm"); code != 200 || p.Status != "active" || e.state("nginx_state") != "on" {
		t.Fatalf("confirm: %d %s %+v", code, msg, p)
	}
	if code, _, msg := e.post("on"); code != 409 || msg != "already_on" {
		t.Fatalf("on twice: %d %s", code, msg)
	}
	e.helper("off", "removed")
	if code, p, _ := e.post("off"); code != 200 || p.Status != "off" || e.state("nginx_deadline") != "" {
		t.Fatalf("off: %d %+v", code, p)
	}
	if _, err := os.Stat(filepath.Join(e.root, "removed")); err != nil {
		t.Fatal("rules were not removed at once")
	}
}

func TestProtectionRefusals(t *testing.T) {
	e := newProtectEnv(t)
	if code, _, _ := e.call(http.MethodPost, `{"do":"on"}`, "text/plain"); code != http.StatusUnsupportedMediaType {
		t.Errorf("form from another website: %d", code)
	}
	if code, _, _ := e.post("whatever"); code != http.StatusBadRequest {
		t.Errorf("unknown action: %d", code)
	}
	_ = os.Remove(filepath.Join(e.root, "var/guard.pid"))
	if code, _, msg := e.post("on"); code != 409 || msg != "guard_missing" {
		t.Errorf("without the guard: %d %s", code, msg)
	}
	if e.state("nginx_state") != "" {
		t.Error("a refused request changed the state")
	}
	_ = os.Remove(filepath.Join(e.root, "target/bin/autoban-guard.sh")) // like the SRM package
	if code, p, _ := e.call(http.MethodGet, "", ""); code != 200 || p.Available {
		t.Errorf("SRM: %d %+v", code, p)
	}
	if code, _, _ := e.post("on"); code != http.StatusBadRequest {
		t.Errorf("SRM, on: %d", code)
	}
}

func TestLoadLangFallsBackToEnglish(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "lang"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "lang/lang_enu.json"), []byte(`{"a":"A","b":"B"}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "lang/lang_fre.json"), []byte(`{"a":"À"}`), 0o644)
	code, m := loadLang(dir, "fre")
	if code != "fre" || m["a"] != "À" || m["b"] != "B" {
		t.Fatalf("got %s %v", code, m)
	}
}
