// Package llm lets rvbbit spend local-model tokens instead of OpenRouter's.
// rvbbit posts to {base}/api/v1/chat/completions and {base}/api/v1/embeddings;
// OpenAI-compatible local servers (ollama, llama.cpp, LM Studio, vLLM) serve
// the same bodies under {url}/chat/completions and {url}/embeddings. Proxy
// is the bridge between the two.
package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
)

// Proxy is a running bridge.
type Proxy struct {
	URL string // what to set rvbbit_base_url to
	srv *http.Server
}

// Start listens on a loopback port and forwards /api/v1/* to upstream/*,
// where upstream is an OpenAI-compatible base such as
// http://localhost:11434/v1. Decisions (/api/alpha/decisions) are a
// gateway-only API with no local equivalent and get a 501 that says so.
//
// The caller's Authorization header and other credentials are not forwarded.
// If the upstream wants a key of its own, pass it as key.
func Start(upstream, key string) (*Proxy, error) {
	u, err := url.Parse(upstream)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("--llm %q: want an http(s) URL of an OpenAI-compatible API, e.g. http://localhost:11434/v1", upstream)
	}
	base := strings.TrimRight(u.Path, "/")
	rp := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(u)
		r.Out.URL.Path = base + strings.TrimPrefix(r.In.URL.Path, "/api/v1")
		r.Out.URL.RawPath = ""
		r.Out.Host = u.Host
		// rvbbit signs every request with the gateway key from the
		// environment. That key is for the gateway, not for this server.
		for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key", "Api-Key", "Http-Referer", "X-Title"} {
			r.Out.Header.Del(h)
		}
		if key != "" {
			r.Out.Header.Set("Authorization", "Bearer "+key)
		}
	}}
	mux := http.NewServeMux()
	mux.Handle("/api/v1/", rp)
	mux.HandleFunc("/api/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		if b, err := io.ReadAll(io.LimitReader(r.Body, 64<<20)); err == nil {
			b = translateReasoning(b)
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
			r.Header.Set("Content-Length", strconv.Itoa(len(b)))
		}
		rp.ServeHTTP(w, r)
	})
	mux.HandleFunc("/api/alpha/decisions", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":{"message":"decisions (rvbbit.truth, choose, decide, trees) need a gateway that serves /api/alpha/decisions; a local model serves the chat operators (MEANS, ABOUT, rvbbit.summarize, classify, prompt, …) and embeddings"}}`, http.StatusNotImplemented)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{URL: "http://" + ln.Addr().String(), srv: &http.Server{Handler: mux}}
	go func() { _ = p.srv.Serve(ln) }()
	return p, nil
}

// translateReasoning turns OpenRouter's reasoning switch, which rvbbit
// sends, into the one OpenAI-compatible servers read: ollama ignores
// {"reasoning":{"enabled":false}}, and a thinking model then spends its
// whole budget on hidden reasoning and answers with nothing. Bodies it does
// not understand pass unchanged.
func translateReasoning(body []byte) []byte {
	var req map[string]json.RawMessage
	if json.Unmarshal(body, &req) != nil {
		return body
	}
	if _, set := req["reasoning_effort"]; set {
		return body
	}
	var r struct {
		Enabled *bool  `json:"enabled"`
		Effort  string `json:"effort"`
	}
	if raw, ok := req["reasoning"]; !ok || json.Unmarshal(raw, &r) != nil {
		return body
	}
	switch {
	case r.Enabled != nil && !*r.Enabled:
		req["reasoning_effort"] = json.RawMessage(`"none"`)
	case r.Effort != "":
		req["reasoning_effort"], _ = json.Marshal(r.Effort)
	default:
		return body
	}
	delete(req, "reasoning")
	out, err := json.Marshal(req)
	if err != nil {
		return body
	}
	return out
}

// Close stops the bridge.
func (p *Proxy) Close() error { return p.srv.Close() }
