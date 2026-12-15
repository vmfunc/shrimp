//go:build !nostore

package store

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vmfunc/shrimp/internal/vmaddr"
)

const (
	fixtures = "../vectors/testdata/testvectors_v1"
	key      = "test key"
)

func export(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "w.duckdb")
	sum, err := Export(path, key, fixtures, []string{"testdata/rec1"})
	if err != nil {
		t.Fatal(err)
	}
	if sum.Files != 2 || sum.Tests != 5 || sum.Recordings != 1 {
		t.Errorf("summary %+v", sum)
	}
	if sum.Frames[vmaddr.App] != 2 || sum.Frames[vmaddr.VHS] != 2 || sum.Frames[vmaddr.EBPF] != 2 {
		t.Errorf("frames %v", sum.Frames)
	}
	return path
}

func one(t *testing.T, db *DB, q string) string {
	t.Helper()
	r, err := db.Query(q)
	if err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	if len(r.Rows) != 1 || len(r.Rows[0]) != 1 {
		t.Fatalf("%s: %v", q, r.Rows)
	}
	return r.Rows[0][0]
}

func TestExportQuery(t *testing.T) {
	path := export(t)
	raw, _ := os.ReadFile(path)
	for _, s := range []string{"long form encoding", "BerEncodedSignature", "deadbeef", "secp384r1"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("%q is in the file in plaintext", s)
		}
	}
	if _, err := Export(path, key, fixtures, nil); err == nil {
		t.Error("export over an existing file")
	}

	db, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for q, want := range map[string]string{
		"SELECT count(*) FROM tests":                                                                                              "5",
		"SELECT encrypted FROM duckdb_databases() WHERE database_name = 'wp'":                                                     "true",
		"SELECT fields->>'sig' FROM tests WHERE file = 'ecdsa_demo' AND tc_id = 2":                                                "308145deadbeef",
		"SELECT fields->'publicKey'->>'curve' FROM test_groups WHERE group_idx = 1":                                               "secp384r1",
		"SELECT count(*) FROM findings WHERE flag = 'ValidSignature'":                                                             "2",
		"SELECT bug_type FROM findings WHERE tc_id = 2":                                                                           "BER_ENCODING",
		"SELECT file FROM cves WHERE cve = 'CVE-2020-14966'":                                                                      "ecdsa_demo",
		"SELECT count(*) FROM notes WHERE file = 'ecdsa_demo'":                                                                    "3",
		"SELECT position('BerEncodedSignature (BER_ENCODING)' IN doc) > 0 FROM test_docs WHERE tc_id = 2 AND file = 'ecdsa_demo'": "true",
		"SELECT text FROM frames WHERE addr = 'vm://colima/rec1/ebpf/0'":                                                          "hi\n",
		"SELECT t_rel_ms FROM frames WHERE addr = 'vm://colima/rec1/ebpf/1'":                                                      "0.1",
		"SELECT t_rel_ms FROM frames WHERE addr = 'vm://colima/rec1/app/1'":                                                       "0.5",
		"SELECT t_rel_ms FROM frames WHERE addr = 'vm://colima/rec1/vhs/1'":                                                       "50",
		"SELECT octet_length(cursor_png) FROM frames WHERE addr = 'vm://colima/rec1/vhs/0'":                                       "9",
		"SELECT tc_id FROM screens WHERE seq = 1":                                                                                 "2",
		"SELECT value FROM meta WHERE key = 'source'":                                                                             "https://github.com/C2SP/wycheproof.git",
	} {
		if got := one(t, db, q); got != want {
			t.Errorf("%s = %q, want %q", q, got, want)
		}
	}

	for addr, rows := range map[string]int{
		"vm://colima":            1,
		"vm://colima/rec1":       3,
		"vm://colima/rec1/vhs":   2,
		"vm://colima/rec1/app/1": 1,
		"vm://colima/nope/app/1": 0,
		"vm://other.colima":      0,
	} {
		a, err := vmaddr.Parse(addr)
		if err != nil {
			t.Fatal(err)
		}
		r, err := db.Query(AddrQuery(a))
		if err != nil {
			t.Errorf("%s: %v", addr, err)
		} else if len(r.Rows) != rows {
			t.Errorf("%s: %d rows, want %d", addr, len(r.Rows), rows)
		}
	}
	a, _ := vmaddr.Parse("vm://colima/rec1/vhs/1")
	r, err := db.Query(FramePNG(a))
	if err != nil || len(r.Raw) != 1 || !bytes.HasSuffix(r.Raw[0][0].([]byte), []byte("B")) {
		t.Errorf("png of vhs/1: %v %v", r, err)
	}
	if err := db.Exec("CREATE TABLE x(a INT)"); err == nil {
		t.Error("an export opened for querying is writable")
	}
}

func TestKeys(t *testing.T) {
	path := export(t)
	if _, err := Open(path, "wrong"); err == nil || !strings.Contains(err.Error(), "Wrong encryption key") {
		t.Errorf("wrong key: %v", err)
	} else if strings.Contains(err.Error(), "wrong") && strings.Contains(err.Error(), "'wrong'") {
		t.Errorf("error repeats the key: %v", err)
	}
	if _, err := Open(path, ""); err == nil {
		t.Error("empty key accepted")
	}
	if _, err := Open(filepath.Join(t.TempDir(), "none.duckdb"), key); err == nil {
		t.Error("opened a file that does not exist")
	}
}

func TestReadWrites(t *testing.T) {
	ws, err := ReadWrites("testdata/rec1/ebpf.txt")
	if err != nil {
		t.Fatal(err)
	}
	if len(ws) != 2 || ws[0].PID != 42 || ws[0].Asked != 7 || string(ws[0].Payload) != "\x1b[2Jhi\n" || ws[1].MonoNS != 5000200000 {
		t.Errorf("%+v", ws)
	}
	bad := filepath.Join(t.TempDir(), "bad.txt")
	os.WriteFile(bad, []byte("W 1 2 3 4 zz\n"), 0o644)
	if _, err := ReadWrites(bad); err == nil {
		t.Error("bad hex accepted")
	}
}

// No key, however odd, may come back out in an error message, and every key
// must open the file it made and no other.
func TestKeysStayOutOfErrors(t *testing.T) {
	keys := []string{
		"plain passphrase", "with 'quotes' in it", "unicode clé ✓",
		`back\slash`, `a\x41`, "tab\there", "nul\x00byte", "bell\x07", "\xff\xfe not utf-8", "new\nline",
	}
	dir := t.TempDir()
	for i, key := range keys {
		path := filepath.Join(dir, fmt.Sprintf("k%d.duckdb", i))
		d, err := open(path, key, false)
		if err != nil {
			t.Errorf("key %q: cannot create: %v", key, err)
			continue
		}
		if err := d.Exec("CREATE TABLE t AS SELECT 42 AS n"); err != nil {
			t.Fatal(err)
		}
		d.Close()
		if d, err := Open(path, key); err != nil {
			t.Errorf("key %q does not reopen its own file: %v", key, err)
		} else {
			d.Close()
		}
		for _, wrong := range []string{key + "x", "other", `a\x4`, "aA", "nul"} {
			d, err := Open(path, wrong)
			if err == nil {
				d.Close()
				if wrong != key {
					t.Errorf("file made with %q opened with %q", key, wrong)
				}
				continue
			}
			for _, secret := range []string{key, wrong} {
				if len(secret) > 3 && strings.Contains(err.Error(), secret) {
					t.Errorf("the error for key %q shows a key: %v", wrong, err)
				}
			}
			if strings.Contains(err.Error(), "ENCRYPTION_KEY") || strings.Contains(err.Error(), "ATTACH") {
				t.Errorf("the error shows the statement: %v", err)
			}
		}
	}
}

// After Lockdown, a query still reads the export; with full, it reads
// nothing else.
func TestLockdown(t *testing.T) {
	path := export(t)
	secret := filepath.Join(t.TempDir(), "secret.txt")
	os.WriteFile(secret, []byte("local file"), 0o600)
	read := "SELECT content FROM read_text('" + secret + "')"

	d, err := Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Lockdown(false); err != nil {
		t.Fatal(err)
	}
	if res, err := d.Query("SELECT count(*) FROM frames WHERE layer = 'app'"); err != nil || res.Rows[0][0] == "0" {
		t.Fatalf("frames after the lockdown: %v %v", res, err)
	}
	if res, err := d.Query("SELECT fields->>'msg' FROM tests WHERE fields->>'msg' IS NOT NULL LIMIT 1"); err != nil || len(res.Rows) != 1 {
		t.Fatalf("json after the lockdown: %v %v", res, err)
	}
	if _, err := d.Query("SELECT * FROM read_text('https://example.invalid/x')"); err == nil {
		t.Error("a URL was read with extension loading off")
	}
	d.Close()

	d, err = Open(path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if res, err := d.Query(read); err != nil || res.Rows[0][0] != "local file" {
		t.Fatalf("the control read failed: %v", err)
	}
	if err := d.Lockdown(true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Query(read); err == nil {
		t.Error("a local file was read after the full lockdown")
	}
	if res, err := d.Query("SELECT count(*) FROM frames"); err != nil || res.Rows[0][0] == "0" {
		t.Fatalf("the export is unreadable after the full lockdown: %v %v", res, err)
	}
	if err := d.Exec("SET enable_external_access = true"); err == nil {
		t.Error("external access could be turned back on")
	}
}

// A manifest that names another recording than its directory is refused.
func TestManifestMustMatchItsDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "rec2")
	os.MkdirAll(dir, 0o755)
	b, _ := os.ReadFile("testdata/rec1/manifest.json")
	os.WriteFile(filepath.Join(dir, "manifest.json"), b, 0o644)
	if _, err := Export(filepath.Join(t.TempDir(), "x.duckdb"), key, fixtures, []string{dir}); err == nil || !strings.Contains(err.Error(), "not of this directory") {
		t.Fatalf("a manifest of rec1 was exported from a directory named rec2: %v", err)
	}
}
