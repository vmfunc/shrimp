//go:build !nostore

// Package store writes the vectors and recordings into an encrypted DuckDB
// file and queries it, with the rvbbit semantic SQL extension available.
package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
	duckdb "github.com/duckdb/duckdb-go/v2"

	"github.com/vmfunc/shrimp/internal/record"
	"github.com/vmfunc/shrimp/internal/safefile"
	"github.com/vmfunc/shrimp/internal/ui"
	"github.com/vmfunc/shrimp/internal/vectors"
	"github.com/vmfunc/shrimp/internal/vmaddr"
)

// Available reports whether this build can read and write DuckDB files.
const Available = true

//go:embed schema.sql
var schema string

// catalog is the name the encrypted file is attached under.
const catalog = "wp"

// DB is an open, attached database file.
type DB struct {
	db   *sql.DB
	conn *sql.Conn
}

func lit(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// keyLiteral writes a key as a SQL string with every byte as \xNN. DuckDB
// reads the key as a blob: written plainly, a key with a backslash is
// reinterpreted, one with a non-ASCII character is refused, and in both
// cases the error message quotes the key. Escaped, any bytes are a key and
// none of them is ever parsed. A plain ASCII key gives the same blob either
// way, so files made the old way still open.
func keyLiteral(key string) string {
	var b strings.Builder
	b.Grow(4*len(key) + 2)
	b.WriteByte('\'')
	for i := 0; i < len(key); i++ {
		fmt.Fprintf(&b, "\\x%02X", key[i])
	}
	b.WriteByte('\'')
	return b.String()
}

// attachError says why a file did not open, without the statement that was
// run and without the key, in whatever form DuckDB might quote it.
func attachError(err error, key string) string {
	msg := strings.TrimPrefix(err.Error(), "Invalid Input Error: ")
	if i := strings.Index(msg, "\nLINE "); i >= 0 {
		msg = msg[:i] // the parser quotes the statement from here on
	}
	for _, form := range []string{keyLiteral(key), strings.Trim(keyLiteral(key), "'"), lit(key)} {
		msg = strings.ReplaceAll(msg, form, "<key>")
	}
	if len(key) >= 4 {
		msg = strings.ReplaceAll(msg, key, "<key>")
	}
	return strings.TrimSpace(msg)
}

// open attaches the file at path under its encryption key.
func open(path, key string, readOnly bool) (*DB, error) {
	if key == "" {
		return nil, fmt.Errorf("an encryption key is required")
	}
	db, err := sql.Open("duckdb", "")
	if err != nil {
		return nil, err
	}
	conn, err := db.Conn(context.Background())
	if err != nil {
		db.Close()
		return nil, err
	}
	d := &DB{db, conn}
	opts := "ENCRYPTION_KEY " + keyLiteral(key)
	if readOnly {
		opts += ", READ_ONLY"
	}
	if err := d.Exec("ATTACH " + lit(path) + " AS " + catalog + " (" + opts + ")"); err != nil {
		d.Close()
		return nil, fmt.Errorf("%s: %s", path, attachError(err, key))
	}
	if err := d.Exec("USE " + catalog); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// Open attaches an exported file for reading.
func Open(path, key string) (*DB, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	return open(path, key, true)
}

// Exec runs statements that return nothing.
func (d *DB) Exec(q string) error {
	_, err := d.conn.ExecContext(context.Background(), q)
	return err
}

// Close detaches and closes the database.
func (d *DB) Close() error {
	_ = d.conn.Close()
	return d.db.Close()
}

func (d *DB) appender(table string) (*duckdb.Appender, error) {
	var a *duckdb.Appender
	err := d.conn.Raw(func(c any) error {
		var err error
		a, err = duckdb.NewAppender(c.(driver.Conn), catalog, "main", table)
		return err
	})
	return a, err
}

// Summary says what an export wrote.
type Summary struct {
	Files, Tests, Recordings int
	Frames                   map[string]int // by layer
	Bytes                    int64
}

// Export writes the vector files of vectorDir and the recordings in recDirs
// to a new encrypted DuckDB file at path.
func Export(path, key, vectorDir string, recDirs []string) (*Summary, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%s exists; remove it or choose another name", path)
	}
	d, err := open(path, key, false)
	if err != nil {
		return nil, err
	}
	sum := &Summary{Frames: map[string]int{}}
	err = d.export(vectorDir, recDirs, sum)
	if err == nil {
		err = d.Exec("CHECKPOINT")
	}
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return nil, err
	}
	if st, err := os.Stat(path); err == nil {
		sum.Bytes = st.Size()
	}
	return sum, nil
}

// jsonColumns are loaded as text, then converted: the appender would encode
// a Go string bound for a JSON column as a JSON string, not as the object.
var jsonColumns = [][2]string{{"tests", "fields"}, {"test_groups", "fields"}, {"recordings", "versions"}}

func (d *DB) export(vectorDir string, recDirs []string, sum *Summary) error {
	if err := d.Exec(schema); err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	if err := d.vectors(vectorDir, sum); err != nil {
		return err
	}
	for _, dir := range recDirs {
		if err := d.recording(dir, sum); err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
	}
	meta, err := d.appender("meta")
	if err != nil {
		return err
	}
	for _, c := range jsonColumns {
		if err := d.Exec(fmt.Sprintf("ALTER TABLE %s ALTER %s TYPE JSON", c[0], c[1])); err != nil {
			return fmt.Errorf("%s.%s to JSON: %w", c[0], c[1], err)
		}
	}
	for _, kv := range [][2]string{
		{"exported_at", time.Now().UTC().Format(time.RFC3339)},
		{"vectors", vectorDir},
		{"source", vectors.Repo},
		{"addressing", "vm://[<instance>.]<driver>/<recording>/<layer>/<seq>; layers app, vhs, ebpf"},
	} {
		if err := meta.AppendRow(kv[0], kv[1]); err != nil {
			return err
		}
	}
	return meta.Close()
}

func list(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func compact(fields []vectors.Field) string {
	return vectors.Value{Kind: vectors.Object, Fields: fields}.Compact()
}

func (d *DB) vectors(dir string, sum *Summary) error {
	infos, err := vectors.Index(dir)
	if err != nil {
		return err
	}
	var apps [4]*duckdb.Appender
	for i, t := range []string{"files", "notes", "test_groups", "tests"} {
		if apps[i], err = d.appender(t); err != nil {
			return err
		}
	}
	files, notes, groups, tests := apps[0], apps[1], apps[2], apps[3]
	for i := range infos {
		info := &infos[i]
		if info.Err != nil {
			continue // not a vector file
		}
		f, err := vectors.Load(info.Path)
		if err != nil {
			return fmt.Errorf("%s: %w", info.Path, err)
		}
		c := info.Counts
		if err := files.AppendRow(info.Name, info.Path, info.Algorithm, info.Schema, info.Header,
			int32(info.Groups), int32(info.Tests), int32(c[vectors.Valid]), int32(c[vectors.Invalid]), int32(c[vectors.Acceptable])); err != nil {
			return err
		}
		flags := make([]string, 0, len(info.Notes))
		for flag := range info.Notes {
			flags = append(flags, flag)
		}
		sort.Strings(flags)
		for _, flag := range flags {
			n := info.Notes[flag]
			if err := notes.AppendRow(info.Name, flag, n.BugType, n.Description, n.Effect, list(n.CVEs), list(n.Links)); err != nil {
				return err
			}
		}
		for _, g := range f.Groups {
			if err := groups.AppendRow(info.Name, int32(g.Index), g.Type, compact(g.Fields)); err != nil {
				return err
			}
		}
		for _, t := range f.Tests {
			if err := tests.AppendRow(info.Name, int32(t.Group.Index), int32(t.TcID), t.Result, t.Comment, list(t.Flags), compact(t.Fields)); err != nil {
				return err
			}
		}
		sum.Files++
		sum.Tests += len(f.Tests)
	}
	for _, a := range apps {
		if err := a.Close(); err != nil {
			return err
		}
	}
	return nil
}

// frame is one row of the frames table.
type frame struct {
	layer  string
	seq    int
	tNS    any // int64 or nil
	relMS  float64
	text   any
	app    *ui.Frame
	png    any
	cursor any
	write  *Write
}

func (d *DB) recording(dir string, sum *Summary) error {
	b, err := safefile.Read(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return fmt.Errorf("not a recording: %w", err)
	}
	var m record.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	rec, err := vmaddr.Parse(m.Addr)
	if err != nil {
		return err
	}
	// The directory's name is how prove and verify find a recording. A
	// manifest that claims another name would export under an address whose
	// proof is of something else.
	if abs, err := filepath.Abs(dir); err != nil {
		return err
	} else if name := filepath.Base(abs); rec.Kind() != "recording" || rec.Recording != m.ID || name != m.ID {
		return fmt.Errorf("%s: the manifest is of recording %q at %s, not of this directory", dir, m.ID, m.Addr)
	}
	versions, _ := json.Marshal(m.Versions)
	var wall, mono any
	if m.Clock != nil {
		wall, mono = m.Clock.WallNS, m.Clock.MonoNS
	}
	recs, err := d.appender("recordings")
	if err != nil {
		return err
	}
	if err := recs.AppendRow(m.Addr, m.ID, m.Host, time.Unix(0, m.StartedNS).UTC(), int32(m.Framerate), list(m.Layers), string(versions), m.Tape, wall, mono); err != nil {
		return err
	}
	if err := recs.Close(); err != nil {
		return err
	}
	var frames []frame

	apps, err := ReadApp(filepath.Join(dir, "app.jsonl"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	var origin int64
	if len(apps) > 0 {
		origin = apps[0].TNS
	}
	for i := range apps {
		a := &apps[i]
		// Numbered by position, as the other layers and the proof are.
		frames = append(frames, frame{layer: vmaddr.App, seq: i, tNS: a.TNS, relMS: float64(a.TNS-origin) / 1e6, text: a.Text, app: a})
	}

	pngs, _ := filepath.Glob(filepath.Join(dir, "frames", "frame-text-*.png"))
	sort.Strings(pngs)
	for i, p := range pngs {
		text, err := safefile.Read(p)
		if err != nil {
			return err
		}
		fr := frame{layer: vmaddr.VHS, seq: i, relMS: float64(i) * 1000 / float64(max(m.Framerate, 1)), png: text}
		if cur, err := safefile.Read(strings.Replace(p, "frame-text-", "frame-cursor-", 1)); err == nil {
			fr.cursor = cur
		}
		frames = append(frames, fr)
	}

	writes, err := ReadWrites(filepath.Join(dir, "ebpf.txt"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for i := range writes {
		w := &writes[i]
		fr := frame{layer: vmaddr.EBPF, seq: i, text: ansi.Strip(string(w.Payload)), write: w}
		if m.Clock != nil {
			t := w.MonoNS + m.Clock.WallNS - m.Clock.MonoNS
			fr.tNS = t
			if origin == 0 {
				origin = t
			}
			fr.relMS = float64(t-origin) / 1e6
		} else if len(writes) > 0 {
			fr.relMS = float64(w.MonoNS-writes[0].MonoNS) / 1e6
		}
		frames = append(frames, fr)
	}

	app, err := d.appender("frames")
	if err != nil {
		return err
	}
	for _, f := range frames {
		row := []driver.Value{rec.Frame(f.layer, f.seq).String(), m.ID, f.layer, int32(f.seq), f.tNS, f.relMS, f.text}
		if a := f.app; a != nil {
			row = append(row, int32(a.Cols), int32(a.Rows), a.Focus, a.File, int32(a.TcID), a.Result)
		} else {
			row = append(row, nil, nil, nil, nil, nil, nil)
		}
		row = append(row, f.png, f.cursor)
		if w := f.write; w != nil {
			row = append(row, int32(w.PID), int32(w.FD), int32(w.Asked), w.Payload)
		} else {
			row = append(row, nil, nil, nil, nil)
		}
		if err := app.AppendRow(row...); err != nil {
			return fmt.Errorf("%s frame %d: %w", f.layer, f.seq, err)
		}
		sum.Frames[f.layer]++
	}
	sum.Recordings++
	return app.Close()
}

// ReadApp reads the app layer of a recording.
func ReadApp(path string) ([]ui.Frame, error) {
	b, err := safefile.Read(path)
	if err != nil {
		return nil, err
	}
	var out []ui.Frame
	for _, l := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		var f ui.Frame
		if err := json.Unmarshal([]byte(l), &f); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, f)
	}
	return out, nil
}

// Write is one write(2) seen by the kernel.
type Write struct {
	MonoNS  int64
	PID, FD int
	Asked   int // bytes the program asked to write; more than len(Payload) when the trace cut it
	Payload []byte
}

// ReadWrites parses the ebpf layer of a recording: the lines vm/writes.bt prints.
func ReadWrites(path string) ([]Write, error) {
	b, err := safefile.Read(path)
	if err != nil {
		return nil, err
	}
	var out []Write
	for n, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 5 || f[0] != "W" {
			continue
		}
		var w Write
		var e1, e2, e3, e4 error
		w.MonoNS, e1 = strconv.ParseInt(f[1], 10, 64)
		w.PID, e2 = strconv.Atoi(f[2])
		w.FD, e3 = strconv.Atoi(f[3])
		w.Asked, e4 = strconv.Atoi(f[4])
		w.Payload, err = hex.DecodeString(strings.Join(f[5:], ""))
		for _, e := range []error{e1, e2, e3, e4, err} {
			if e != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, n+1, e)
			}
		}
		out = append(out, w)
	}
	return out, nil
}
