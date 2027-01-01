package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestNews(t *testing.T) {
	e := newHitsEnv(t)
	call := func(method, kind string) (int, string) {
		r := httptest.NewRequest(method, "/?action=news", strings.NewReader("{}"))
		r.Header.Set("Content-Type", kind)
		w := httptest.NewRecorder()
		e.s.handleNews(w, r)
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	if code, out := call("GET", ""); code != http.StatusOK || out != `{"show":false}` {
		t.Fatalf("without the protection: %d %s", code, out)
	}
	e.write("target/bin/autoban-guard.sh", "", 0o755)
	if _, out := call("GET", ""); out != `{"show":true}` {
		t.Fatalf("after an update: %s", out)
	}
	if code, _ := call("POST", "text/plain"); code != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong type: %d", code)
	}
	if _, out := call("GET", ""); out != `{"show":true}` {
		t.Fatalf("a refused request counts as seen: %s", out)
	}
	if code, out := call("POST", "application/json"); code != http.StatusOK || out != `{"show":false}` {
		t.Fatalf("closing: %d %s", code, out)
	}
	if _, out := call("GET", ""); out != `{"show":false}` {
		t.Fatalf("shown again: %s", out)
	}
}

// The install script must know the current value, or new users see the dialog.
func TestNewsVersionInPostinst(t *testing.T) {
	b, err := os.ReadFile("../../PKG/scripts/postinst")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "VALUES('"+stateNewsSeen+"','"+newsVersion+"')") {
		t.Fatal("postinst does not set " + newsVersion)
	}
}
