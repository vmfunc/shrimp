// Package safefile reads recordings without following links. A recording
// comes back from a container, and may come from someone else: a link in it
// named manifest.json would otherwise have shrimp read, or overwrite, the
// file it points to.
package safefile

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Read reads a regular file. It refuses links and special files.
func Read(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is %s, not a regular file", path, kind(info.Mode()))
	}
	return os.ReadFile(path)
}

func kind(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "a link"
	case m.IsDir():
		return "a directory"
	}
	return "a special file"
}

// Files lists the regular files under dir, as slash-separated paths relative
// to it, in lexical order. Anything that is neither a regular file nor a
// directory is an error.
func Files(dir string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is %s; a recording holds only files and directories", p, kind(d.Type()))
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}

// Scrub removes every link and special file under dir and returns what it
// removed. Directories and regular files stay.
func Scrub(dir string) (removed []string, err error) {
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || d.Type().IsRegular() {
			return nil
		}
		if err := os.Remove(p); err != nil {
			return err
		}
		removed = append(removed, p)
		return nil
	})
	return removed, err
}
