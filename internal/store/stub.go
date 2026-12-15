//go:build nostore

// Package store is left out of this build (tag nostore): the capture image
// only runs the TUI and has no use for DuckDB.
package store

import (
	"errors"

	"github.com/vmfunc/shrimp/internal/vmaddr"
)

const Available = false

var errNoStore = errors.New("this build has no DuckDB support (built with -tags nostore)")

type (
	DB     struct{}
	Rvbbit struct {
		Mock               bool
		BaseURL, ChatModel string
	}
	Result struct {
		Columns []string
		Rows    [][]string
		Raw     [][]any
	}
	Summary struct {
		Files, Tests, Recordings int
		Frames                   map[string]int
		Bytes                    int64
	}
)

func Export(string, string, string, []string) (*Summary, error) { return nil, errNoStore }
func Open(string, string) (*DB, error)                          { return nil, errNoStore }
func (*DB) Close() error                                        { return nil }
func (*DB) LoadRvbbit(Rvbbit) error                             { return errNoStore }
func (*DB) Lockdown(bool) error                                 { return errNoStore }
func (*DB) Query(string) (*Result, error)                       { return nil, errNoStore }
func AddrQuery(vmaddr.Addr) string                              { return "" }
func FramePNG(vmaddr.Addr) string                               { return "" }
