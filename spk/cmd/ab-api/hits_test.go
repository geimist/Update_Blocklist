package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type hitsEnv struct {
	t    *testing.T
	s    *server
	root string
}

func newHitsEnv(t *testing.T) *hitsEnv {
	root := t.TempDir()
	for _, dir := range []string{"var", "target/bin", "run"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("AUTOBAN_RUN", filepath.Join(root, "run"))
	return &hitsEnv{t: t, root: root, s: &server{varDir: filepath.Join(root, "var"), target: filepath.Join(root, "target")}}
}

func (e *hitsEnv) write(name, text string, mode os.FileMode) {
	if err := os.WriteFile(filepath.Join(e.root, name), []byte(text), mode); err != nil {
		e.t.Fatal(err)
	}
}

func (e *hitsEnv) call(method, query, body, kind string) (int, hitStatus) {
	r := httptest.NewRequest(method, "/?action=hits"+query, strings.NewReader(body))
	r.Header.Set("Content-Type", kind)
	w := httptest.NewRecorder()
	e.s.handleHits(w, r)
	var out hitStatus
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func TestHitsNotAvailable(t *testing.T) {
	e := newHitsEnv(t)
	if code, out := e.call("GET", "", "", ""); code != http.StatusOK || out.Available {
		t.Fatalf("GET without the counter: %d %+v", code, out)
	}
	if code, _ := e.call("POST", "", `{"do":"on"}`, "application/json"); code != http.StatusBadRequest {
		t.Fatalf("POST without the counter: %d", code)
	}
}

// The SRM package has the counter, but not the guard.
func TestHitsOnRouter(t *testing.T) {
	e := newHitsEnv(t)
	started := filepath.Join(e.root, "started")
	e.write("target/bin/autoban-counter.sh", "#!/bin/sh\ntouch '"+started+"'\n", 0o755)
	db, err := e.s.db()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`INSERT INTO hits VALUES(?,1,2,3)`, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	code, out := e.call("POST", "", `{"do":"on"}`, "application/json")
	if code != http.StatusOK || !out.Available || !out.Enabled || out.Web {
		t.Fatalf("on: %d %+v", code, out)
	}
	if len(out.Days) != 1 || out.Days[0].Other != 6 || out.Days[0].WebOpen != 0 || out.Days[0].WebDenied != 0 {
		t.Fatalf("not one sum: %+v", out.Days)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(started); err == nil {
		t.Fatal("only the scheduler may start the counter")
	}
}

func TestHitsDays(t *testing.T) {
	e := newHitsEnv(t)
	e.write("target/bin/autoban-guard.sh", "", 0o755)
	e.write("target/bin/autoban-counter.sh", "", 0o755)
	db, err := e.s.db()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	noon := time.Date(now.Year(), now.Month(), now.Day(), 12, 0, 0, 0, time.Local)
	add := func(day time.Time, a, b, c int) {
		if _, err := db.Exec(`INSERT INTO hits VALUES(?,?,?,?)`, day.Unix(), a, b, c); err != nil {
			t.Fatal(err)
		}
	}
	add(noon, 1, 2, 3)
	add(noon.Add(-time.Hour), 10, 20, 30)
	add(noon.AddDate(0, 0, -2), 5, 0, 0)
	add(noon.AddDate(0, 0, -50), 7, 0, 0)
	db.Close()

	check := func(name, query string, want ...string) {
		t.Helper()
		_, out := e.call("GET", query, "", "")
		var got []string
		for _, d := range out.Days {
			got = append(got, fmt.Sprintf("%s %d/%d/%d", d.Day, d.WebOpen, d.WebDenied, d.Other))
		}
		if strings.Join(got, ", ") != strings.Join(want, ", ") {
			t.Errorf("%s: got %q want %q", name, got, want)
		}
	}
	day := func(back int, sums string) string { return noon.AddDate(0, 0, -back).Format("2006-01-02") + " " + sums }
	check("30 days", "", day(2, "5/0/0"), day(0, "11/22/33"))
	check("everything", "&days=0", day(50, "7/0/0"), day(2, "5/0/0"), day(0, "11/22/33"))

	e.write("run/autoban.hits", fmt.Sprintf("hour=%012d\nweb_open=000000100\nweb_denied=000000000\nother=000000009\n", noon.Unix()), 0o644)
	check("current hour is added", "", day(2, "5/0/0"), day(0, "111/22/42"))
	e.write("run/autoban.hits", fmt.Sprintf("hour=%012d\nweb_open=1\nweb_denied=0\nother=0\n", noon.AddDate(0, 0, -1).Unix()), 0o644)
	check("day without a row", "", day(2, "5/0/0"), day(1, "1/0/0"), day(0, "11/22/33"))
	for _, broken := range []string{"", "hour=x\n", "hour=3600\nweb_open=-1\nweb_denied=0\nother=0\n"} {
		e.write("run/autoban.hits", broken, 0o644)
		check("broken live file", "", day(2, "5/0/0"), day(0, "11/22/33"))
	}
}

func TestHitsSwitch(t *testing.T) {
	e := newHitsEnv(t)
	e.write("target/bin/autoban-guard.sh", "", 0o755)
	e.write("target/bin/autoban-counter.sh", "#!/bin/sh\necho x > '"+e.root+"/started'\n", 0o755)
	if code, _ := e.call("POST", "", `do=on`, "application/x-www-form-urlencoded"); code != http.StatusUnsupportedMediaType {
		t.Errorf("form was accepted: %d", code)
	}
	if code, _ := e.call("POST", "", `{"do":"x"}`, "application/json"); code != http.StatusBadRequest {
		t.Errorf("unknown command: %d", code)
	}
	if _, out := e.call("GET", "", "", ""); !out.Available || out.Enabled {
		t.Errorf("must be off by default: %+v", out)
	}
	if _, out := e.call("POST", "", `{"do":"on"}`, "application/json"); !out.Enabled {
		t.Errorf("not turned on: %+v", out)
	}
	for i := 0; ; i++ {
		if _, err := os.Stat(filepath.Join(e.root, "started")); err == nil {
			break
		} else if i > 100 {
			t.Fatal("counter was not started")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, out := e.call("POST", "", `{"do":"off"}`, "application/json"); out.Enabled {
		t.Errorf("not turned off: %+v", out)
	}
}
