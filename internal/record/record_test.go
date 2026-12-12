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
	tp := tape("/rec", "shrimp /vectors", "Sleep 1s\n")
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
