package main

import (
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"autoban/internal/appdb"
)

// Protection of Web Station and the reverse proxy through nginx.
//
// ab-api only writes the wish of the user to the table state. The rules are
// applied, checked and removed by autoban-guard.sh. The keys are described there.
// These keys must never be reachable through handleSettings, otherwise the
// protection could be turned on without the confirmation.

const (
	// must match CONFIRM_SECONDS in autoban-guard.sh
	protectConfirmSeconds = 300
)

type protection struct {
	Available bool `json:"available"`
	// off | disabled (turned off by AutoBan) | pending | active | starting | paused | stuck
	Status    string `json:"status"`
	Reason    string `json:"reason"`
	OffAt     int64  `json:"off_at"`
	Remaining int64  `json:"remaining"`
	// Active tells whether the rules are in place right now, also while pending
	Active    bool   `json:"active"`
	Guard     bool   `json:"guard"`
	Autoblock bool   `json:"autoblock"`
	Rules     int64  `json:"rules"`
	MaxRules  int64  `json:"max_rules"`
	// Entries of the block list, and how many of them the rules cover. Fewer
	// means that the list was shortened, because the device is too slow for it.
	Entries   int64  `json:"entries"`
	Covered   int64  `json:"covered"`
	CostUs    int64  `json:"cost_us"`
	MaxCostUs int64  `json:"max_cost_us"`
	Checked   int64  `json:"checked"`
	Client    string `json:"client"`
	// allowed | blocked | none, empty if unknown
	ClientState string `json:"client_state"`
}

func procPath(name string) string {
	root := os.Getenv("AUTOBAN_PROC")
	if root == "" {
		root = "/proc"
	}
	return filepath.Join(root, name)
}

func uptimeSeconds() (int64, bool) {
	b, err := os.ReadFile(procPath("uptime"))
	if err != nil {
		return 0, false
	}
	whole, _, _ := strings.Cut(string(b), ".")
	n, err := strconv.ParseInt(strings.TrimSpace(whole), 10, 64)
	return n, err == nil
}

func bootID() string {
	b, _ := os.ReadFile(procPath("sys/kernel/random/boot_id"))
	return strings.TrimSpace(string(b))
}

// The SRM package does not contain the guard. Without it nothing may be turned on.
func (s *server) protectionAvailable() bool {
	st, err := os.Stat(filepath.Join(s.target, "bin", "autoban-guard.sh"))
	return err == nil && st.Mode().IsRegular()
}

func parseKV(text string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			out[k] = v
		}
	}
	return out
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	host, _, _ = strings.Cut(host, "%") // zone of a link-local address
	ip := net.ParseIP(host)
	if ip == nil {
		return ""
	}
	return ip.String()
}

// protectionStatus describes what is really the case, not only what was set.
func protectionStatus(state, kv map[string]string, uptime int64, boot string) protection {
	num := func(m map[string]string, key string) int64 {
		n, _ := strconv.ParseInt(m[key], 10, 64)
		return n
	}
	p := protection{
		Available: true,
		Active:    kv["state"] == "active",
		Reason:    kv["reason"],
		Rules:     num(kv, "rules"),
		MaxRules:  num(kv, "max_rules"),
		Entries:   num(kv, "entries"),
		Covered:   num(kv, "covered"),
		CostUs:    -1,
		MaxCostUs: num(kv, "max_cost_us"),
		Checked:   num(kv, "checked"),
	}
	if _, ok := kv["cost_us"]; ok {
		p.CostUs = num(kv, "cost_us")
	}
	switch state["nginx_state"] {
	case "pending":
		p.Status = "pending"
		if boot != "" && state["nginx_boot"] == boot {
			p.Remaining = min(max(num(state, "nginx_deadline")-uptime, 0), protectConfirmSeconds)
		}
	case "on":
		switch {
		case p.Active:
			p.Status = "active"
		case kv["state"] == "stuck":
			p.Status = "stuck"
		// /run is empty after a restart, so there is no result until the guard
		// has waited long enough.
		case p.Reason == "" || p.Reason == "not_applied" || p.Reason == "removed":
			p.Status = "starting"
		default:
			p.Status = "paused"
		}
	default:
		switch {
		case kv["state"] == "stuck":
			p.Status = "stuck"
		case state["nginx_off_reason"] != "":
			p.Status = "disabled"
			p.Reason = state["nginx_off_reason"]
			p.OffAt = num(state, "nginx_off_at")
		default:
			p.Status = "off"
			p.Reason = ""
		}
	}
	return p
}

func (s *server) readProtection(db *sql.DB, r *http.Request) (protection, error) {
	state, err := appdb.State(db)
	if err != nil {
		return protection{}, err
	}
	// The exit code is not 0 while the protection is off.
	out, _ := s.helperCmd("nginx-status").Output()
	uptime, _ := uptimeSeconds()
	p := protectionStatus(state, parseKV(string(out)), uptime, bootID())
	p.Guard = pidAlive(filepath.Join(s.varDir, "guard.pid"), "autoban-guard")
	attempts, _ := strconv.Atoi(fileKV(synoinfoPath(), "autoblock_attempts"))
	p.Autoblock = attempts > 0
	p.Client = clientIP(r)
	// Reads the whole block list, so only ask when the answer is shown.
	if p.Client != "" && (p.Status == "off" || p.Status == "disabled") {
		if out, err := s.helperCmd("nginx-lookup", p.Client).Output(); err == nil {
			p.ClientState = strings.TrimSpace(string(out))
		}
	}
	return p, nil
}

func synoinfoPath() string {
	if v := os.Getenv("AUTOBAN_SYNOINFO"); v != "" {
		return v
	}
	return "/etc/synoinfo.conf"
}

func (s *server) handleProtection(w http.ResponseWriter, r *http.Request) {
	if !s.protectionAvailable() {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, protection{})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not_available"})
		return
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
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad request"})
			return
		}
		p, err := s.readProtection(db, r)
		if err != nil {
			writeErr(w, err)
			return
		}
		reason, code := "", http.StatusConflict
		switch body.Do {
		case "on":
			reason, err = s.protectionOn(db, p)
		case "confirm":
			reason, err = s.protectionConfirm(db, p)
		case "off":
			err = s.protectionOff(db)
		default:
			reason, code = "bad request", http.StatusBadRequest
		}
		if err != nil {
			writeErr(w, err)
			return
		}
		if reason != "" {
			writeJSON(w, code, map[string]string{"error": reason})
			return
		}
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	p, err := s.readProtection(db, r)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *server) wakeGuard() error {
	return os.WriteFile(filepath.Join(s.varDir, "guard.reload"), []byte("1\n"), 0o644)
}

// protectionOn starts the time limit. The first result is a reason for a refusal.
func (s *server) protectionOn(db *sql.DB, p protection) (string, error) {
	switch p.Status {
	case "off", "disabled":
	default:
		return "already_on", nil
	}
	uptime, ok := uptimeSeconds()
	boot := bootID()
	switch {
	case !p.Guard || !ok || boot == "":
		return "guard_missing", nil // nobody would take the rules away again
	case !p.Autoblock:
		return "autoblock_off", nil
	}
	tx, err := db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM state WHERE key IN ('nginx_off_reason','nginx_off_at')`); err != nil {
		return "", err
	}
	for k, v := range map[string]string{
		"nginx_deadline": strconv.FormatInt(uptime+protectConfirmSeconds, 10),
		"nginx_boot":     boot,
		"nginx_state":    "pending",
	} {
		if _, err := tx.Exec(`INSERT OR REPLACE INTO state(key, value) VALUES(?, ?)`, k, v); err != nil {
			return "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return "", s.wakeGuard()
}

// protectionConfirm only accepts what the user could really try out.
func (s *server) protectionConfirm(db *sql.DB, p protection) (string, error) {
	if p.Status != "pending" || p.Remaining <= 0 {
		return "not_pending", nil
	}
	if !p.Active {
		return "not_active", nil
	}
	res, err := db.Exec(`UPDATE state SET value='on' WHERE key='nginx_state' AND value='pending'`)
	if err != nil {
		return "", err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "not_pending", err
	}
	return "", s.wakeGuard()
}

func (s *server) protectionOff(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM state WHERE key LIKE 'nginx\_%' ESCAPE '\'`); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO state(key, value) VALUES('nginx_state', 'off')`); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// At once, even if the guard does not run. It removes the rules as well if
	// it was just about to check them.
	cmd := s.helperCmd("nginx-remove")
	if err := cmd.Start(); err == nil {
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(20 * time.Second): // nginx is slow, the UI shows the progress
		}
	}
	return s.wakeGuard()
}
