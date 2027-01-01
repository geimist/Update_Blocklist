// Package appdb speichert Einstellungen, Zustand und Laufstatistik von AutoBan.
//
// Größenkompromiss: modernc.org/sqlite ist in ab-api eingebettet (~10 MB pro
// Architektur). Das Hauptskript und ab-helper nutzen bereits das DSM-sqlite3.
// Wir behalten die Go-Bibliothek vorerst, weil die CGI-Schicht damit
// Transaktionen, Prepared Statements und Schema-Embed ohne SQL-Escaping und
// ohne Prozess-Spawn pro Request bekommt – Auth/Validierung/JSON bleiben in Go
// und die App-DB-Anbindung bleibt robust. Geschwindigkeit der GUI spielt keine
// Rolle; spürbar ist nur die Binary-/SPK-Größe. Später möglich: modernc
// zugunsten von DSM-sqlite3 ersetzen und Go als CGI behalten.
package appdb

import (
	"database/sql"
	_ "embed"
	"fmt"
	"os"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

type Run struct {
	ID          int64  `json:"id"`
	StartedAt   int64  `json:"started_at"`
	DurationMs  int64  `json:"duration_ms"`
	OnlineCount int    `json:"online_count"`
	Diffs       int    `json:"diffs"`
	Added       int    `json:"added"`
	Expired     int    `json:"expired"`
	GeoIPSkip   int    `json:"geoip_skip"`
	CountBefore int    `json:"count_before"`
	CountAfter  int    `json:"count_after"`
	Status      string `json:"status"`
	Message     string `json:"message"`
}

func Open(path string) (*sql.DB, error) {
	_, statErr := os.Stat(path)
	existed := statErr == nil
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		return nil, err
	}
	if err := ensureTelemetryEnabled(db, existed); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func ensureTelemetryEnabled(db *sql.DB, existed bool) error {
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM settings WHERE key='telemetry_enabled'`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	val := "1"
	if existed {
		val = "0"
	}
	_, err := db.Exec(`INSERT INTO settings(key, value) VALUES('telemetry_enabled', ?)`, val)
	return err
}

func Settings(db *sql.DB) (map[string]string, error) {
	rows, err := db.Query(`SELECT key, value FROM settings ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

func SetSettings(db *sql.DB, values map[string]string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	// INSERT OR REPLACE statt UPSERT: derselbe Satz läuft auch gegen SQLite 3.10 (DSM 6).
	stmt, err := tx.Prepare(`INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer stmt.Close()
	for k, v := range values {
		if _, err := stmt.Exec(k, v); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func GetState(db *sql.DB, key string) (string, error) {
	var v string
	err := db.QueryRow(`SELECT value FROM state WHERE key=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func SetState(db *sql.DB, key, value string) error {
	_, err := db.Exec(`INSERT OR REPLACE INTO state(key, value) VALUES(?, ?)`, key, value)
	return err
}

func DeleteState(db *sql.DB, key string) error {
	_, err := db.Exec(`DELETE FROM state WHERE key=?`, key)
	return err
}

func HasSuccessfulRun(db *sql.DB) (bool, error) {
	var n int
	err := db.QueryRow(`SELECT 1 FROM runs WHERE status IN ('ok', 'recovery') LIMIT 1`).Scan(&n)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func State(db *sql.DB) (map[string]string, error) {
	rows, err := db.Query(`SELECT key, value FROM state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// Runs returns the newest single runs. FoldDays keeps those of today and yesterday,
// up to 576 with the shortest interval of 5 minutes.
func Runs(db *sql.DB, limit int) ([]Run, error) {
	rows, err := db.Query(`SELECT id, started_at, duration_ms, online_count, diffs, added,
		expired, geoip_skip, count_before, count_after, status, message
		FROM runs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		var r Run
		if err := rows.Scan(&r.ID, &r.StartedAt, &r.DurationMs, &r.OnlineCount, &r.Diffs,
			&r.Added, &r.Expired, &r.GeoIPSkip, &r.CountBefore, &r.CountAfter, &r.Status, &r.Message); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	if out == nil {
		out = []Run{}
	}
	return out, rows.Err()
}

// LastRunID tells the UI whether there is a new run, 0 if there is none.
func LastRunID(db *sql.DB) (id int64, err error) {
	err = db.QueryRow(`SELECT ifnull(max(id), 0) FROM runs`).Scan(&id)
	return id, err
}

func InsertRun(db *sql.DB, r Run) error {
	_, err := db.Exec(`INSERT INTO runs(started_at, duration_ms, online_count, diffs, added,
		expired, geoip_skip, count_before, count_after, status, message)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		r.StartedAt, r.DurationMs, r.OnlineCount, r.Diffs, r.Added, r.Expired,
		r.GeoIPSkip, r.CountBefore, r.CountAfter, r.Status, r.Message)
	if err != nil {
		return err
	}
	return FoldDays(db)
}

// FoldDays schreibt jeden Tag, der noch Einzelläufe hat, nach run_days:
// Bestand und Listengröße als letzter Wert, hinzugefügte Adressen als Summe.
// Einzelläufe von heute und gestern bleiben in runs, damit die Laufliste echt bleibt.
func FoldDays(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Dieselbe Faltung wie im Shell-Skript, ohne Fensterfunktionen (SQLite >= 3.25)
	// und ohne UPSERT (SQLite >= 3.24). DSM 6 bleibt bei 3.10.
	if _, err := tx.Exec(`
INSERT OR REPLACE INTO run_days(day, online_count, added, count_after)
SELECT d.day,
       (SELECT online_count FROM runs
         WHERE date(started_at, 'unixepoch', 'localtime') = d.day
         ORDER BY started_at DESC, id DESC LIMIT 1),
       (SELECT SUM(added) FROM runs
         WHERE date(started_at, 'unixepoch', 'localtime') = d.day),
       (SELECT count_after FROM runs
         WHERE date(started_at, 'unixepoch', 'localtime') = d.day
         ORDER BY started_at DESC, id DESC LIMIT 1)
FROM (SELECT DISTINCT date(started_at, 'unixepoch', 'localtime') AS day FROM runs) AS d`); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM runs WHERE started_at < strftime('%s','now','localtime','start of day','utc','-1 day')`); err != nil {
		return err
	}
	return tx.Commit()
}

// DayPoint is one chart column.
type DayPoint struct {
	Day    string `json:"day"`
	Online int    `json:"online"`
	Added  int    `json:"added"`
	Total  int    `json:"total"`
}

// LastDay returns the newest day with a run, nil if there is none. Single runs
// are only kept for today and yesterday.
func LastDay(db *sql.DB) (*DayPoint, error) {
	var p DayPoint
	err := db.QueryRow(`SELECT day, online_count, added, count_after FROM run_days ORDER BY day DESC LIMIT 1`).
		Scan(&p.Day, &p.Online, &p.Added, &p.Total)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// Days returns daily points. span <= 0 means the whole history.
func Days(db *sql.DB, span int) ([]DayPoint, error) {
	query := `
SELECT day, online_count, added, count_after
FROM run_days
ORDER BY day ASC`
	args := []any{}
	if span > 0 {
		query = `
SELECT day, online_count, added, count_after
FROM run_days
WHERE day >= date('now','localtime', ?)
ORDER BY day ASC`
		args = append(args, fmt.Sprintf("-%d days", span))
	}
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DayPoint
	for rows.Next() {
		var p DayPoint
		if err := rows.Scan(&p.Day, &p.Online, &p.Added, &p.Total); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if out == nil {
		out = []DayPoint{}
	}
	return out, rows.Err()
}

func Get(db *sql.DB, key string) (string, error) {
	var v string
	err := db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("missing setting %s", key)
	}
	return v, err
}
