package main

import (
	"net/http"
	"strings"

	"autoban/internal/appdb"
)

const (
	stateNewsSeen = "news_seen"
	// Release whose new features the UI shows once after an update. postinst
	// sets the same value for new installations, which do not need the dialog.
	newsVersion = "1.3"
)

// handleNews tells the UI whether to show the new features and remembers that
// the user has seen them. Versions up to 1.2.5 did not write this entry.
func (s *server) handleNews(w http.ResponseWriter, r *http.Request) {
	// The features do not exist in the SRM package.
	if !s.protectionAvailable() {
		writeJSON(w, http.StatusOK, map[string]bool{"show": false})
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
		if err := appdb.SetState(db, stateNewsSeen, newsVersion); err != nil {
			writeErr(w, err)
			return
		}
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	state, err := appdb.State(db)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"show": state[stateNewsSeen] != newsVersion})
}
