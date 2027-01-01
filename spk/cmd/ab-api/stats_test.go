package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// Single runs disappear after two days, the overview then needs the last day.
func TestStatsLastDay(t *testing.T) {
	e := newHitsEnv(t)
	stats := func() string {
		w := httptest.NewRecorder()
		e.s.handleStats(w, httptest.NewRequest("GET", "/?action=stats", nil))
		return w.Body.String()
	}
	if out := stats(); !strings.Contains(out, `"last_day":null`) {
		t.Fatalf("without runs: %s", out)
	}
	db, err := e.s.db()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO run_days(day, online_count, added, count_after) VALUES('2026-12-01',5,1,6),('2026-12-03',7,2,8)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if out := stats(); !strings.Contains(out, `"last_day":{"day":"2026-12-03","online":7,"added":2,"total":8}`) {
		t.Fatalf("with days: %s", out)
	}
}

// With an interval of 5 minutes two days have up to 576 runs, the list shows all of them.
func TestStatsAllRuns(t *testing.T) {
	e := newHitsEnv(t)
	db, err := e.s.db()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<576)
		INSERT INTO runs(started_at, duration_ms, online_count, diffs, added, expired, geoip_skip, count_before, count_after, status, message)
		SELECT 1000+i*300, 0, 0, 0, 0, 0, 0, 0, 0, 'ok', '' FROM n`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	w := httptest.NewRecorder()
	e.s.handleStats(w, httptest.NewRequest("GET", "/?action=stats", nil))
	if n := strings.Count(w.Body.String(), `"started_at"`); n != 576 {
		t.Fatalf("%d runs instead of 576", n)
	}
}
