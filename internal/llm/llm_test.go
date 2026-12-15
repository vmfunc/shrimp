package llm

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProxy(t *testing.T) {
	var gotPath, gotBody string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotPath, gotBody = r.URL.Path, string(b)
		io.WriteString(w, `{"ok":true}`)
	}))
	defer up.Close()
	p, err := Start(up.URL+"/v1", "")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	resp, err := http.Post(p.URL+"/api/v1/chat/completions", "application/json", strings.NewReader(`{"model":"m","reasoning":{"enabled":false}}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if gotPath != "/v1/chat/completions" || gotBody != `{"model":"m","reasoning_effort":"none"}` || string(b) != `{"ok":true}` {
		t.Errorf("forwarded to %q with %q, answered %q", gotPath, gotBody, b)
	}
	http.Post(p.URL+"/api/v1/embeddings", "application/json", strings.NewReader(`{}`))
	if gotPath != "/v1/embeddings" {
		t.Errorf("embeddings went to %q", gotPath)
	}
	resp, _ = http.Post(p.URL+"/api/alpha/decisions", "application/json", nil)
	if resp.StatusCode != http.StatusNotImplemented {
		t.Errorf("decisions: %d", resp.StatusCode)
	}
	for _, bad := range []string{"", "localhost:11434", "ftp://x/v1"} {
		if _, err := Start(bad, ""); err == nil {
			t.Errorf("Start(%q) accepted", bad)
		}
	}
}

func TestTranslateReasoning(t *testing.T) {
	for in, want := range map[string]string{
		`{"model":"m","reasoning":{"enabled":false}}`:                           `{"model":"m","reasoning_effort":"none"}`,
		`{"model":"m","reasoning":{"effort":"low"}}`:                            `{"model":"m","reasoning_effort":"low"}`,
		`{"model":"m","reasoning":{"enabled":true}}`:                            `{"model":"m","reasoning":{"enabled":true}}`,
		`{"model":"m","reasoning":{"enabled":false},"reasoning_effort":"high"}`: `{"model":"m","reasoning":{"enabled":false},"reasoning_effort":"high"}`,
		`{"model":"m"}`: `{"model":"m"}`,
		`not json`:      `not json`,
	} {
		if got := string(translateReasoning([]byte(in))); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
}

// The gateway key that rvbbit puts on every request must stop at the bridge.
func TestProxyKeepsCredentialsBack(t *testing.T) {
	var got http.Header
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		io.WriteString(w, `{}`)
	}))
	defer up.Close()
	send := func(p *Proxy, path string) {
		req, _ := http.NewRequest("POST", p.URL+path, strings.NewReader(`{"model":"m"}`))
		req.Header.Set("Authorization", "Bearer sk-or-gateway-secret")
		req.Header.Set("Cookie", "session=1")
		req.Header.Set("X-Api-Key", "also-secret")
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	p, err := Start(up.URL+"/v1", "")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, path := range []string{"/api/v1/chat/completions", "/api/v1/embeddings"} {
		send(p, path)
		for _, h := range []string{"Authorization", "Cookie", "X-Api-Key"} {
			if v := got.Get(h); v != "" {
				t.Errorf("%s: %s reached the upstream: %q", path, h, v)
			}
		}
		if got.Get("Content-Type") != "application/json" {
			t.Errorf("%s: the content type was lost", path)
		}
	}

	// A key meant for the upstream is sent, and only that one.
	q, err := Start(up.URL+"/v1", "upstream-key")
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	send(q, "/api/v1/chat/completions")
	if v := got.Get("Authorization"); v != "Bearer upstream-key" {
		t.Errorf("Authorization = %q", v)
	}
}
