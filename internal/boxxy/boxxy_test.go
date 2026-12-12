package boxxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fake mimics boxxy serve (cmd/serve/main.go): a guest is defined by a def
// form, started by vz/start-vm!, and reports its state by vz/vm-state.
type fake struct {
	mu     sync.Mutex
	guests map[string]string
	exprs  []string
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/health":
		json.NewEncoder(w).Encode(map[string]any{"status": "ok", "provider": "boxxy", "trit": 0})
		return
	case "/vz":
	default:
		http.NotFound(w, r)
		return
	}
	var msg struct{ ID, Expr string }
	json.NewDecoder(r.Body).Decode(&msg)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exprs = append(f.exprs, msg.Expr)
	reply := func(result, err string) {
		json.NewEncoder(w).Encode(map[string]string{"id": msg.ID, "result": result, "error": err})
	}
	field := func(prefix string) string { return strings.TrimSuffix(strings.TrimPrefix(msg.Expr, prefix), ")") }
	switch {
	case strings.HasPrefix(msg.Expr, "(def "):
		f.guests[strings.Fields(msg.Expr)[1]] = "stopped"
		reply("#'user/x", "")
	case strings.HasPrefix(msg.Expr, "(vz/vm-state "):
		if s, ok := f.guests[field("(vz/vm-state ")]; ok {
			reply(s, "")
		} else {
			reply("", "undefined symbol: "+field("(vz/vm-state "))
		}
	case strings.HasPrefix(msg.Expr, "(vz/start-vm! "):
		f.guests[field("(vz/start-vm! ")] = "running"
		reply("true", "")
	default:
		reply("", "unexpected: "+msg.Expr)
	}
}

func TestUp(t *testing.T) {
	f := &fake{guests: map[string]string{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	c := New(srv.URL)

	if _, err := c.Up("cap", "", time.Second); err == nil || !strings.Contains(err.Error(), "--boxxy-guest") {
		t.Errorf("undefined guest without forms: %v", err)
	}
	state, err := c.Up("cap", "(def cap (vz/new-vm cfg))", time.Second)
	if err != nil || state != "running" {
		t.Fatalf("Up: %q %v", state, err)
	}
	want := []string{"(vz/vm-state cap)", "(vz/vm-state cap)", "(def cap (vz/new-vm cfg))", "(vz/vm-state cap)", "(vz/start-vm! cap)", "(vz/vm-state cap)"}
	if strings.Join(f.exprs, "|") != strings.Join(want, "|") {
		t.Errorf("exprs\n got %q\nwant %q", f.exprs, want)
	}
	f.exprs = nil
	if state, err := c.Up("cap", "", time.Second); err != nil || state != "running" || len(f.exprs) != 1 {
		t.Errorf("already running: %q %v %q", state, err, f.exprs)
	}
	if _, err := c.State("Bad Name"); err == nil {
		t.Error("bad name accepted")
	}
	if err := New("http://127.0.0.1:1").Health(); err == nil || !strings.Contains(err.Error(), "boxxy serve") {
		t.Errorf("no server: %v", err)
	}
}
