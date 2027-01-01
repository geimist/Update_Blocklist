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
