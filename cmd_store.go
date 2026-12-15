package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/x/ansi"
	"golang.org/x/term"

	"github.com/vmfunc/shrimp/internal/llm"
	"github.com/vmfunc/shrimp/internal/store"
	clean "github.com/vmfunc/shrimp/internal/term"
	"github.com/vmfunc/shrimp/internal/vmaddr"
)

// keyEnv names the variable that can hold the database key.
const keyEnv = "SHRIMP_DB_KEY"

// dbKey gets the encryption key without it ever being a command argument:
// from a file, from the environment, or typed at the terminal.
func dbKey(keyFile string, confirm bool) (string, error) {
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return "", err
		}
		if key := strings.TrimRight(string(b), "\r\n"); key != "" {
			return key, nil
		}
		return "", fmt.Errorf("%s is empty", keyFile)
	}
	if key := os.Getenv(keyEnv); key != "" {
		return key, nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", fmt.Errorf("no encryption key: set %s, pass --key-file, or run at a terminal to type it", keyEnv)
	}
	read := func(prompt string) (string, error) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	key, err := read("encryption key: ")
	if err != nil {
		return "", err
	}
	if key == "" {
		return "", fmt.Errorf("empty key")
	}
	if confirm {
		again, err := read("again: ")
		if err != nil {
			return "", err
		}
		if again != key {
			return "", fmt.Errorf("the keys differ")
		}
	}
	return key, nil
}

// errNoStore explains a build without DuckDB.
var errNoStore = fmt.Errorf("this shrimp was built without DuckDB (-tags nostore), so it cannot export or query; use a release build or build with cgo")

func cmdExport(args []string) error {
	if !store.Available {
		return errNoStore
	}
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	out := fs.String("o", "shrimp.duckdb", "file to write; must not exist")
	recs := fs.String("recordings", "recordings", "directory of recordings to include (made by record); none if missing")
	keyFile := fs.String("key-file", "", "file holding the encryption key (default: $"+keyEnv+", else typed)")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "usage: shrimp export [flags] [dir]\n\nWrites every vector and every recorded frame to an AES-256-GCM encrypted\nDuckDB file. Tables: files, notes, test_groups, tests, recordings, frames;\nviews: findings, cves, test_docs, screens.\n\nflags:\n")
		fs.PrintDefaults()
	}
	pos := parse(fs, args)
	dir, err := vectorDir(arg(pos, 0), false)
	if err != nil {
		return err
	}
	var recDirs []string
	manifests, _ := filepath.Glob(filepath.Join(*recs, "*", "manifest.json"))
	for _, m := range manifests {
		recDirs = append(recDirs, filepath.Dir(m))
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s exists; remove it or choose another name", *out)
	}
	key, err := dbKey(*keyFile, true)
	if err != nil {
		return err
	}
	if len(key) < 12 {
		fmt.Fprintf(os.Stderr, "warning: the key is %d bytes long; a key that short can be guessed\n", len(key))
	}
	sum, err := store.Export(*out, key, dir, recDirs)
	if err != nil {
		return err
	}
	fmt.Printf("%s  %.1f MB, encrypted\n  %s tests in %d files\n", *out, float64(sum.Bytes)/1e6, commaInt(sum.Tests), sum.Files)
	fmt.Printf("  %d recordings", sum.Recordings)
	for _, l := range vmaddr.Layers {
		if n := sum.Frames[l]; n > 0 {
			fmt.Printf(" · %s %d", l, n)
		}
	}
	fmt.Println()
	return nil
}

func commaInt(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func cmdQuery(args []string) error {
	if !store.Available {
		return errNoStore
	}
	fs := flag.NewFlagSet("query", flag.ExitOnError)
	keyFile := fs.String("key-file", "", "file holding the encryption key (default: $"+keyEnv+", else typed)")
	mock := fs.Bool("mock", false, "rvbbit answers in-process: no model, no key, no cost (for trying queries)")
	llmURL := fs.String("llm", "", "OpenAI-compatible API to spend instead of OpenRouter, e.g. http://localhost:11434/v1 for a local model")
	model := fs.String("model", "", "chat model for rvbbit's operators (with --llm: a model that server has)")
	noRvbbit := fs.Bool("no-rvbbit", false, "plain DuckDB: do not install or load the rvbbit extension")
	asJSON := fs.Bool("json", false, "print rows as JSON lines")
	png := fs.String("png", "", "with a vm:// address of a vhs frame: write its image to this file")
	width := fs.Int("width", 60, "widest a column is printed before it is cut")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: shrimp query [flags] db [sql | vm://address]

Runs SQL on an export, with rvbbit semantic SQL (github.com/ryrobes/rvbbitduck)
loaded and its grammar on. A vm:// address prints what it names: a frame, a
layer's frames, a recording's layers, or a machine's recordings. Without SQL,
lists the tables.

  query db "SELECT flag, count(*) FROM findings GROUP BY ALL ORDER BY 2 DESC LIMIT 5"
  query db "SELECT file, tc_id FROM test_docs WHERE doc MEANS 'signature forgery' LIMIT 5"
  query db vm://colima/20261212t060108-f085/ebpf/3

rvbbit calls OpenRouter with $OPENROUTER_API_KEY unless --mock or --llm is given.

flags:
`)
		fs.PrintDefaults()
	}
	pos := parse(fs, args)
	if len(pos) < 1 || len(pos) > 2 {
		fs.Usage()
		return fmt.Errorf("want a database file and at most one query")
	}
	if _, err := os.Stat(arg(pos, 0)); err != nil {
		return err
	}
	q := "SELECT table_name AS name, lower(table_type) AS kind FROM information_schema.tables WHERE table_catalog = 'wp' ORDER BY table_type, table_name"
	var addr *vmaddr.Addr
	if len(pos) == 2 {
		q = arg(pos, 1)
		if strings.HasPrefix(q, vmaddr.Scheme+"://") {
			a, err := vmaddr.Parse(q)
			if err != nil {
				return err
			}
			addr, q = &a, store.AddrQuery(a)
		}
	}
	key, err := dbKey(*keyFile, false)
	if err != nil {
		return err
	}
	db, err := store.Open(arg(pos, 0), key)
	if err != nil {
		return err
	}
	defer db.Close()
	if !*noRvbbit {
		cfg := store.Rvbbit{Mock: *mock, ChatModel: *model}
		if *llmURL != "" {
			proxy, err := llm.Start(*llmURL, os.Getenv("SHRIMP_LLM_KEY"))
			if err != nil {
				return err
			}
			defer proxy.Close()
			cfg.BaseURL = proxy.URL
			if os.Getenv("OPENROUTER_API_KEY") == "" { // rvbbit wants a key; a local server ignores it
				os.Setenv("OPENROUTER_API_KEY", "local")
			}
		}
		if err := db.LoadRvbbit(cfg); err != nil {
			return fmt.Errorf("%w (use --no-rvbbit for plain DuckDB)", err)
		}
	}
	if err := db.Lockdown(*noRvbbit); err != nil {
		return err
	}
	if addr != nil && addr.Kind() == "frame" {
		return showFrame(db, *addr, q, *png)
	}
	res, err := db.Query(q)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		for _, row := range res.Rows {
			obj := map[string]string{}
			for i, c := range res.Columns {
				obj[c] = row[i]
			}
			if err := enc.Encode(obj); err != nil {
				return err
			}
		}
		return nil
	}
	printTable(res, *width)
	return nil
}

// showFrame prints one frame: its row, then what it shows.
func showFrame(db *store.DB, a vmaddr.Addr, q, pngOut string) error {
	res, err := db.Query(q)
	if err != nil {
		return err
	}
	if len(res.Rows) == 0 {
		return fmt.Errorf("%s: no such frame in this export", a)
	}
	text := ""
	for i, c := range res.Columns {
		v := res.Rows[0][i]
		if c == "text" {
			text = v
			continue
		}
		if v != "NULL" {
			fmt.Printf("%-14s %s\n", c, clean.Plain(strings.ReplaceAll(v, "\n", " ")))
		}
	}
	if text != "" && text != "NULL" {
		fmt.Println()
		fmt.Println(strings.TrimRight(clean.Plain(text), "\n"))
	}
	if pngOut == "" {
		return nil
	}
	img, err := db.Query(store.FramePNG(a))
	if err != nil {
		return err
	}
	b, _ := img.Raw[0][0].([]byte)
	if len(b) == 0 {
		return fmt.Errorf("%s has no image; only vhs frames do", a)
	}
	fmt.Fprintf(os.Stderr, "wrote %s (%d bytes)\n", pngOut, len(b))
	return os.WriteFile(pngOut, b, 0o644)
}

// printTable prints rows in aligned columns, cells cut at width.
func printTable(res *store.Result, width int) {
	w := make([]int, len(res.Columns))
	cell := func(s string) string {
		// A cell is data: none of it may steer the terminal.
		s = clean.Plain(strings.ReplaceAll(s, "\n", " "))
		return ansi.Truncate(s, width, "…")
	}
	for i, c := range res.Columns {
		w[i] = ansi.StringWidth(c)
	}
	for _, row := range res.Rows {
		for i, v := range row {
			w[i] = max(w[i], ansi.StringWidth(cell(v)))
		}
	}
	line := func(vals []string) {
		parts := make([]string, len(vals))
		for i, v := range vals {
			v = cell(v)
			parts[i] = v + strings.Repeat(" ", w[i]-ansi.StringWidth(v))
		}
		fmt.Println(strings.TrimRight(strings.Join(parts, "  "), " "))
	}
	line(res.Columns)
	rule := make([]string, len(w))
	for i := range w {
		rule[i] = strings.Repeat("─", w[i])
	}
	fmt.Println(strings.Join(rule, "  "))
	for _, row := range res.Rows {
		line(row)
	}
	fmt.Fprintf(os.Stderr, "%d row", len(res.Rows))
	if len(res.Rows) != 1 {
		fmt.Fprint(os.Stderr, "s")
	}
	fmt.Fprintln(os.Stderr)
}
