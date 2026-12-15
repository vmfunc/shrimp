package record

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/vmfunc/shrimp/internal/vmaddr"
)

func TestDocker(t *testing.T) {
	for addr, want := range map[string][]string{
		"vm://colima":               {"--context", "colima"},
		"vm://build.colima":         {"--context", "colima-build"},
		"vm://desktop-linux.docker": {"--context", "desktop-linux"},
		"vm://lab.example.com.ssh":  {"-H", "ssh://lab.example.com"},
		"vm://boxxy":                {"-H", "ssh://" + BoxxyGuest},
		"vm://capture.boxxy":        {"-H", "ssh://" + BoxxyGuest},
	} {
		a, err := vmaddr.Parse(addr)
		if err != nil {
			t.Fatal(err)
		}
		got, err := Docker(a)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %v %v, want %v", addr, got, err, want)
		}
	}
	t.Setenv(GuestSSHEnv, "bob@192.168.64.7")
	a, _ := vmaddr.Parse("vm://capture.boxxy")
	if got, _ := Docker(a); !reflect.DeepEqual(got, []string{"-H", "ssh://bob@192.168.64.7"}) {
		t.Errorf("guest ssh override: %v", got)
	}
	for _, addr := range []string{"vm://ssh", "vm://local"} {
		a, _ := vmaddr.Parse(addr)
		if _, err := Docker(a); err == nil {
			t.Errorf("%s: no error", addr)
		}
	}
}

func TestTape(t *testing.T) {
	tp, err := tape("/rec", "shrimp /vectors", "Sleep 1s\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`Output "/rec/frames/"`, `Env SHRIMP_TRACE "/rec/app.jsonl"`, "Set Framerate 20", "Hide\nType \"shrimp /vectors\"", "Show\nSleep 1s\nHide"} {
		if !strings.Contains(tp, want) {
			t.Errorf("tape lacks %q:\n%s", want, tp)
		}
	}
	id := NewID()
	if _, err := vmaddr.Parse("vm://colima/" + id); err != nil {
		t.Errorf("id %q is not a valid recording id: %v", id, err)
	}
}

func TestBuildCommand(t *testing.T) {
	docker := func(args ...string) *exec.Cmd { return exec.Command("docker", args...) }
	if _, _, err := buildCommand(Options{}, docker); err == nil || !strings.Contains(err.Error(), "--src") {
		t.Errorf("development build without --src: %v", err)
	}
	if _, _, err := buildCommand(Options{Src: t.TempDir()}, docker); err == nil {
		t.Error("a directory that is not the source tree was accepted")
	}
	cmd, cleanup, err := buildCommand(Options{Src: "../.."}, docker)
	if err != nil || cmd.Args[len(cmd.Args)-1] != "../.." {
		t.Errorf("source build: %v %v", cmd, err)
	}
	cleanup()
	cmd, cleanup, err = buildCommand(Options{Version: "v0.1.0"}, docker)
	if err != nil {
		t.Fatal(err)
	}
	ctx := cmd.Args[len(cmd.Args)-1]
	for _, f := range []string{"Dockerfile", "capture.sh", "writes.bt"} {
		if _, err := os.Stat(filepath.Join(ctx, f)); err != nil {
			t.Errorf("module build context lacks %s", f)
		}
	}
	if !strings.Contains(strings.Join(cmd.Args, " "), "--build-arg VERSION=v0.1.0") {
		t.Errorf("args %v", cmd.Args)
	}
	cleanup()
	if _, err := os.Stat(ctx); !os.IsNotExist(err) {
		t.Errorf("cleanup left %s", ctx)
	}
}

func TestRunCleansUpAfterFailure(t *testing.T) {
	out := t.TempDir()
	a, _ := vmaddr.Parse("vm://colima")
	if _, _, err := Run(Options{Host: a, Out: out}); err == nil { // a development build without --src
		t.Fatal("no error")
	}
	if left, _ := os.ReadDir(out); len(left) != 0 {
		t.Errorf("a failed recording left %v", left)
	}
}

// Paths go into the tape as strings and into bash as single words, whatever
// is in them.
func TestTapeQuoting(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/local/bin/shrimp":  "/usr/local/bin/shrimp",
		"/Users/a b/vectors":     "'/Users/a b/vectors'",
		"/tmp/$(touch pwned)/v":  "'/tmp/$(touch pwned)/v'",
		"/tmp/it's/v":            `'/tmp/it'\''s/v'`,
		"/tmp/`id`/v;rm -rf ~/x": "'/tmp/`id`/v;rm -rf ~/x'",
		"":                       "''",
	} {
		if got := shellWord(in); got != want {
			t.Errorf("shellWord(%q) = %s, want %s", in, got, want)
		}
	}
	tp, err := tape("/out dir", shellWord("/bin/shrimp")+" --no-clone "+shellWord("/tmp/$(touch pwned)/it's"), "Sleep 1s")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`Output "/out dir/session.gif"`, `Env SHRIMP_TRACE "/out dir/app.jsonl"`, `Type "/bin/shrimp --no-clone '/tmp/$(touch pwned)/it'\''s'"`} {
		if !strings.Contains(tp, want) {
			t.Errorf("tape lacks %s:\n%s", want, tp)
		}
	}
	// A double quote in the path moves the tape to another kind of quote.
	tp, err = tape(`/out"dir`, "shrimp", "")
	if err != nil || !strings.Contains(tp, "Output `/out\"dir/session.gif`") {
		t.Errorf("%v\n%s", err, tp)
	}
	if _, err := tape("/a\"b`c'd", "shrimp", ""); err == nil {
		t.Error("a path with all three quotes went into a tape")
	}
	if _, err := tape("/a\nSleep 1s", "shrimp", ""); err == nil {
		t.Error("a path with a line break went into a tape")
	}
}
