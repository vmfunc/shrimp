// Package boxxy drives a boxxy guest (github.com/bmorphism/boxxy) through
// boxxy's remote API, boxxy serve: POST /vz with {"id","expr"} evaluates a
// vz expression in the server's environment and answers {"id","result"} or
// {"id","error"}. A guest is a variable bound in that environment to a VM.
package boxxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// DefaultAPI is where boxxy serve listens by default.
const DefaultAPI = "http://127.0.0.1:7888"

// Client talks to one boxxy serve.
type Client struct {
	URL  string
	HTTP *http.Client
	seq  atomic.Int64
}

// New returns a client for the API at url.
func New(url string) *Client {
	if url == "" {
		url = DefaultAPI
	}
	return &Client{URL: strings.TrimRight(url, "/"), HTTP: &http.Client{Timeout: 2 * time.Minute}}
}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// CheckName reports whether name can be a guest: a symbol in boxxy's Lisp.
func CheckName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("boxxy guest %q: want a name like build-1 (lower-case letters, digits, dashes)", name)
	}
	return nil
}

// Health checks that a boxxy serve answers at the URL.
func (c *Client) Health() error {
	resp, err := c.HTTP.Get(c.URL + "/health")
	if err != nil {
		return fmt.Errorf("boxxy API at %s: %w (start it with: boxxy serve)", c.URL, err)
	}
	defer resp.Body.Close()
	var h struct {
		Status   string `json:"status"`
		Provider string `json:"provider"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil || h.Provider != "boxxy" || h.Status != "ok" {
		return fmt.Errorf("%s/health did not answer as boxxy serve (status %d)", c.URL, resp.StatusCode)
	}
	return nil
}

// EvalError is an error the expression raised in boxxy.
type EvalError struct{ Expr, Msg string }

func (e *EvalError) Error() string { return "boxxy: " + e.Msg }

// Eval evaluates expr and returns the printed value of its last form.
func (c *Client) Eval(expr string) (string, error) {
	id := "shrimp-" + strconv.FormatInt(c.seq.Add(1), 10)
	body, _ := json.Marshal(map[string]string{"id": id, "expr": expr})
	resp, err := c.HTTP.Post(c.URL+"/vz", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("boxxy API at %s: %w", c.URL, err)
	}
	defer resp.Body.Close()
	var r struct {
		ID     string `json:"id"`
		Result string `json:"result"`
		Error  string `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return "", fmt.Errorf("boxxy API: status %d, unreadable answer: %w", resp.StatusCode, err)
	}
	if r.Error != "" {
		return "", &EvalError{expr, r.Error}
	}
	if r.ID != id {
		return "", fmt.Errorf("boxxy API answered request %q with %q", id, r.ID)
	}
	return r.Result, nil
}

// State is the guest's state: running, stopped, paused, starting, stopping,
// error or unknown, as boxxy names them.
func (c *Client) State(name string) (string, error) {
	if err := CheckName(name); err != nil {
		return "", err
	}
	s, err := c.Eval("(vz/vm-state " + name + ")")
	return strings.Trim(s, `"`), err
}

// Up makes sure the guest is running. When boxxy has no guest of that
// name and define is not empty, define is evaluated first: boxxy forms
// that bind name to a VM, as (def <name> (vz/new-vm config)).
func (c *Client) Up(name, define string, timeout time.Duration) (string, error) {
	if err := c.Health(); err != nil {
		return "", err
	}
	state, err := c.State(name)
	if err != nil {
		if _, ok := err.(*EvalError); !ok {
			return "", err
		}
		if define == "" {
			return "", fmt.Errorf("boxxy has no guest %q (%v); pass --boxxy-guest with forms that define it", name, err)
		}
		if _, err := c.Eval(define); err != nil {
			return "", fmt.Errorf("defining guest %q: %w", name, err)
		}
		if state, err = c.State(name); err != nil {
			return "", fmt.Errorf("the --boxxy-guest forms did not define %q: %w", name, err)
		}
	}
	switch state {
	case "running":
		return state, nil
	case "paused":
		_, err = c.Eval("(vz/resume-vm! " + name + ")")
	case "stopped", "unknown", "error":
		_, err = c.Eval("(vz/start-vm! " + name + ")")
	}
	if err != nil {
		return state, err
	}
	deadline := time.Now().Add(timeout)
	for {
		if state, err = c.State(name); err != nil || state == "running" {
			return state, err
		}
		if state == "error" || time.Now().After(deadline) {
			return state, fmt.Errorf("guest %q is %s, not running", name, state)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
