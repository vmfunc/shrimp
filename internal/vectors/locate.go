package vectors

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// Repo is where the vectors are published.
const Repo = "https://github.com/C2SP/wycheproof.git"

// vectorDirs are the directories of a Wycheproof checkout that hold vectors,
// newest layout first.
var vectorDirs = []string{"testvectors_v1", "testvectors"}

// VectorDir returns the directory holding vector files for path, which may be
// a Wycheproof checkout or a directory of vector files.
func VectorDir(path string) (string, bool) {
	for _, sub := range vectorDirs {
		d := filepath.Join(path, sub)
		if hasJSON(d) {
			return d, true
		}
	}
	if hasJSON(path) {
		return path, true
	}
	return "", false
}

func hasJSON(dir string) bool {
	m, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	return len(m) > 0
}

// CacheDir is where Clone keeps its checkout.
func CacheDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "shrimp", "wycheproof"), nil
}

// Locate finds the vectors: the path given, else $WYCHEPROOF_DIR, else a
// checkout in or beside the working directory, else the cached clone. With
// found false, nothing was there and dir is where Clone would put a checkout.
func Locate(arg string) (dir string, found bool, err error) {
	if arg != "" {
		if d, ok := VectorDir(arg); ok {
			return d, true, nil
		}
		return "", false, fmt.Errorf("%s: no Wycheproof vectors there (expected testvectors_v1/*.json)", arg)
	}
	if env := os.Getenv("WYCHEPROOF_DIR"); env != "" {
		if d, ok := VectorDir(env); ok {
			return d, true, nil
		}
		return "", false, fmt.Errorf("WYCHEPROOF_DIR=%s: no Wycheproof vectors there", env)
	}
	cache, err := CacheDir()
	if err != nil {
		return "", false, err
	}
	for _, c := range []string{".", "wycheproof", filepath.Join("..", "wycheproof"), cache} {
		if d, ok := VectorDir(c); ok {
			return d, true, nil
		}
	}
	return cache, false, nil
}

// Clone makes a shallow checkout of the Wycheproof repository at dest,
// showing git's progress on the terminal.
func Clone(dest string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	return run("git", "clone", "--depth", "1", Repo, dest)
}

// Update fast-forwards the checkout that holds vectorDir.
func Update(vectorDir string) error {
	return run("git", "-C", vectorDir, "pull", "--ff-only")
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", name, args[0], err)
	}
	return nil
}
