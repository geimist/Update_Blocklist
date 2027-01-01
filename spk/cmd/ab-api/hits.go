package main

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"autoban/internal/appdb"
)

// Connection attempts from blocked addresses. autoban-counter.sh fills the table
// "hits", ab-api only turns it on and off (key "hits_state") and adds the sums of the
// current hour, which the helper keeps in a file in /run.

type hitStatus struct {
	Available bool           `json:"available"`
	Enabled   bool           `json:"enabled"`
	Running   bool           `json:"running"`
	Web       bool           `json:"web"` // false on SRM: all ports are one sum
	Days      []appdb.HitDay `json:"days"`
}

func (s *server) counterScript() string {
	return filepath.Join(s.target, "bin", "autoban-counter.sh")
}

func (s *server) counterRunning() bool {
	return pidAlive(filepath.Join(s.varDir, "counter.pid"), "autoban-counter")
}

func runDir() string {
	if dir := os.Getenv("AUTOBAN_RUN"); dir != "" {
		return dir
	}
	return "/run"
}

// liveHits reads the sums that are not in app.db yet.
func liveHits() (appdb.HitHour, bool) {
	dir := runDir()
	b, err := os.ReadFile(filepath.Join(dir, "autoban.hits"))
	if os.IsNotExist(err) && dir == "/run" {
		b, err = os.ReadFile("/var/run/autoban.hits") // the helper uses it if /run is not in RAM
	}
	if err != nil {
		return appdb.HitHour{}, false
	}
	kv := parseKV(string(b))
	var h appdb.HitHour
	for key, dst := range map[string]*int64{"hour": &h.Hour, "web_open": &h.WebOpen, "web_denied": &h.WebDenied, "other": &h.Other} {
		n, err := strconv.ParseInt(kv[key], 10, 64)
		if err != nil || n < 0 {
			return appdb.HitHour{}, false
		}
		*dst = n
	}
	return h, h.Hour > 0
}

func (s *server) readHits(db *sql.DB, span int) (hitStatus, error) {
	state, err := appdb.State(db)
	if err != nil {
		return hitStatus{}, err
	}
	out := hitStatus{Available: true, Enabled: state["hits_state"] == "on", Running: s.counterRunning()}
	var live *appdb.HitHour
	if h, ok := liveHits(); ok {
		live = &h
	}
	out.Days, err = appdb.HitDays(db, span, live)
	// Without the protection (SRM) there are no websites to tell apart.
	out.Web = s.protectionAvailable()
	if !out.Web {
		for i, d := range out.Days {
			out.Days[i].Other = d.Other + d.WebOpen + d.WebDenied
			out.Days[i].WebOpen, out.Days[i].WebDenied = 0, 0
		}
	}
	return out, err
}

func (s *server) handleHits(w http.ResponseWriter, r *http.Request) {
	if st, err := os.Stat(s.counterScript()); err != nil || !st.Mode().IsRegular() {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, hitStatus{Days: []appdb.HitDay{}})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not_available"})
		return
	}
	span := 30
	if raw := r.URL.Query().Get("days"); raw != "" {
		span, _ = strconv.Atoi(raw)
	}
	db, err := s.db()
	if err != nil {
		writeErr(w, err)
		return
	}
	defer db.Close()
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		// A form on another website cannot send this type without asking first.
		if kind, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(kind) != "application/json" {
			writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "json expected"})
			return
		}
		var body struct {
			Do string `json:"do"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || (body.Do != "on" && body.Do != "off") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		if err := s.setCounter(db, body.Do); err != nil {
			writeErr(w, err)
			return
		}
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	out, err := s.readHits(db, span)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) setCounter(db *sql.DB, state string) error {
	if _, err := db.Exec(`INSERT OR REPLACE INTO state(key, value) VALUES('hits_state', ?)`, state); err != nil {
		return err
	}
	// On SRM ab-api is not root, but the scheduler is. So only the scheduler starts
	// and ends the counter there, within about 30 seconds.
	if !s.protectionAvailable() {
		return nil
	}
	if state == "off" {
		killPidFile(filepath.Join(s.varDir, "counter.pid"), "autoban-counter")
		return nil
	}
	if s.counterRunning() {
		return nil
	}
	// The scheduler would start it as well, but not while an import is running.
	cmd := exec.Command(s.counterScript())
	cmd.Env = os.Environ()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
