//go:build !nostore

package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/vmfunc/shrimp/internal/vmaddr"
)

// Rvbbit configures the rvbbit extension (github.com/ryrobes/rvbbitduck).
type Rvbbit struct {
	Mock      bool   // answer in-process, without a model or a key
	BaseURL   string // gateway to call instead of OpenRouter
	ChatModel string
}

// LoadRvbbit installs the rvbbit community extension if needed, loads it,
// and turns on its grammar (MEANS, ABOUT, SEMANTIC CASE, …).
func (d *DB) LoadRvbbit(cfg Rvbbit) error {
	if err := d.Exec("INSTALL rvbbit FROM community"); err != nil {
		return fmt.Errorf("installing rvbbit: %w", err)
	}
	if err := d.Exec("LOAD rvbbit"); err != nil {
		return fmt.Errorf("loading rvbbit: %w", err)
	}
	stmts := []string{"SET active_grammar_extensions = ['rvbbit']"}
	if cfg.Mock {
		stmts = append(stmts, "SET rvbbit_transport = 'mock'", "SET rvbbit_ignore_env = true")
	}
	if cfg.BaseURL != "" {
		stmts = append(stmts, "SET rvbbit_base_url = "+lit(cfg.BaseURL))
	}
	if cfg.ChatModel != "" {
		stmts = append(stmts, "SET rvbbit_chat_model = "+lit(cfg.ChatModel))
	}
	for _, s := range stmts {
		if err := d.Exec(s); err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	return nil
}

// Lockdown narrows what SQL can reach before a query runs. An export is a
// database, and a database can hold views: one named frames, in a file from
// someone else, runs whatever SELECT its author wrote as soon as it is
// queried.
//
// Always: no extension is installed or loaded on demand, so a view cannot
// pull in the one that reads URLs. With full, which is for plain DuckDB
// without rvbbit: no access to anything outside the attached file, so a view
// cannot read local files either.
func (d *DB) Lockdown(full bool) error {
	stmts := []string{"SET autoinstall_known_extensions = false", "SET autoload_known_extensions = false"}
	if full {
		stmts = append(stmts, "SET enable_external_access = false")
	}
	for _, s := range stmts {
		if err := d.Exec(s); err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	return nil
}

// Result is the rows of a query, as display strings; Raw keeps blobs.
type Result struct {
	Columns []string
	Rows    [][]string
	Raw     [][]any
}

// Query runs one statement and returns its rows.
func (d *DB) Query(q string) (*Result, error) {
	rows, err := d.conn.QueryContext(context.Background(), q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := &Result{}
	if res.Columns, err = rows.Columns(); err != nil {
		return nil, err
	}
	for rows.Next() {
		vals := make([]any, len(res.Columns))
		ptrs := make([]any, len(vals))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make([]string, len(vals))
		for i, v := range vals {
			row[i] = display(v)
		}
		res.Rows = append(res.Rows, row)
		res.Raw = append(res.Raw, vals)
	}
	return res, rows.Err()
}

func display(v any) string {
	switch v := v.(type) {
	case nil:
		return "NULL"
	case []byte:
		return fmt.Sprintf("<%d bytes>", len(v))
	case time.Time:
		return v.Format(time.RFC3339Nano)
	case []any:
		parts := make([]string, len(v))
		for i, x := range v {
			parts[i] = display(x)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return fmt.Sprint(v)
}

// AddrQuery is the SQL that resolves a vm:// address against an export: a
// frame, the frames of a layer, the layers of a recording, or the
// recordings of a machine.
func AddrQuery(a vmaddr.Addr) string {
	s := lit(a.String())
	switch a.Kind() {
	case "frame":
		return "SELECT * EXCLUDE (png, cursor_png, payload), octet_length(png) AS png_bytes, octet_length(payload) AS payload_bytes FROM frames WHERE addr = " + s
	case "layer":
		return "SELECT addr, seq, round(t_rel_ms) AS t_rel_ms, focus, file, tc_id, coalesce(octet_length(png), octet_length(payload)) AS bytes, left(replace(text, chr(10), ' '), 60) AS text FROM frames WHERE recording = " + lit(a.Recording) + " AND layer = " + lit(a.Layer) + " ORDER BY seq"
	case "recording":
		return "SELECT layer, count(*) AS frames, round(max(t_rel_ms)) AS span_ms, min(addr) AS first FROM frames WHERE recording = " + lit(a.Recording) + " GROUP BY layer ORDER BY layer"
	}
	return "SELECT addr, started, layers, versions FROM recordings WHERE host = " + s + " ORDER BY started"
}

// FramePNG is the SQL for the rendered image of a vhs frame.
func FramePNG(a vmaddr.Addr) string {
	return "SELECT png FROM frames WHERE addr = " + lit(a.String())
}
