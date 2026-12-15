package safefile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinksAreRefusedAndScrubbed(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(outside, []byte("do not touch"), 0o600)
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "frames"), 0o755)
	os.WriteFile(filepath.Join(dir, "app.jsonl"), []byte("{}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "frames", "a.png"), []byte("png"), 0o644)
	if got, err := Files(dir); err != nil || strings.Join(got, " ") != "app.jsonl frames/a.png" {
		t.Fatalf("%v %v", got, err)
	}

	if err := os.Symlink(outside, filepath.Join(dir, "manifest.json")); err != nil {
		t.Skip("no symlinks here")
	}
	os.Symlink(filepath.Dir(outside), filepath.Join(dir, "linked-dir"))
	if _, err := Read(filepath.Join(dir, "manifest.json")); err == nil || !strings.Contains(err.Error(), "a link") {
		t.Fatalf("read through a link: %v", err)
	}
	if _, err := Files(dir); err == nil {
		t.Fatal("a directory with links listed cleanly")
	}
	removed, err := Scrub(dir)
	if err != nil || len(removed) != 2 {
		t.Fatalf("scrubbed %v: %v", removed, err)
	}
	if got, err := Files(dir); err != nil || strings.Join(got, " ") != "app.jsonl frames/a.png" {
		t.Fatalf("after the scrub: %v %v", got, err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "do not touch" {
		t.Fatal("the scrub touched the link's target")
	}
	if b, err := Read(filepath.Join(dir, "app.jsonl")); err != nil || string(b) != "{}\n" {
		t.Fatalf("%q %v", b, err)
	}
}
