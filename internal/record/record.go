// Package record captures a session of the TUI at up to three depths:
// the screens the program drew (app), the frames a terminal rendered from
// them (vhs), and the bytes the kernel carried between the two (ebpf).
package record

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vmfunc/shrimp/internal/boxxy"
	"github.com/vmfunc/shrimp/internal/safefile"
	"github.com/vmfunc/shrimp/internal/vmaddr"
)

//go:embed vm/Dockerfile
var dockerfile string

//go:embed vm/Dockerfile.module
var dockerfileModule string

//go:embed vm/capture.sh
var captureScript string

//go:embed vm/writes.bt
var writesScript string

// Image is the tag of the capture image.
const Image = "shrimp-capture"

// Framerate is the frames per second VHS renders at.
const Framerate = 20

// DefaultTape is the session recorded when no tape is given: a short tour.
const DefaultTape = `Sleep 1s
Type "/" Sleep 300ms Type "ecdsa secp256r1 sha256" Sleep 500ms Enter
Sleep 500ms
Down Sleep 500ms
Tab Sleep 300ms
Type "jjjjj" Sleep 800ms
Type "f" Sleep 800ms Type "jjj" Sleep 800ms Enter
Sleep 1s
Tab Sleep 300ms Type "jjjjjjjj" Sleep 1s
Type "?" Sleep 1500ms Escape
Sleep 500ms
`

// Options says what to record and where.
type Options struct {
	Host    vmaddr.Addr // machine to record on
	Vectors string      // directory of vector files
	Out     string      // directory that gets one subdirectory per recording
	Tape    string      // VHS commands to play; DefaultTape when empty
	EBPF    bool        // also capture the kernel layer
	Src     string      // source tree to build the capture image from; "" builds it from the module at Version
	Version string      // the running release, as v0.1.0; "" for a development build

	// For vm://<guest>.boxxy: boxxy's remote API, forms that define the guest
	// if boxxy has none of that name, and the guest's ssh host.
	BoxxyAPI, BoxxyDefine, GuestSSH string
}

// Clock relates the kernel's monotonic clock, which stamps ebpf frames, to
// the wall clock, which stamps app frames.
type Clock struct {
	WallNS int64 `json:"wall_ns"`
	MonoNS int64 `json:"mono_ns"`
}

// Manifest describes one recording. It is manifest.json in its directory.
type Manifest struct {
	ID        string            `json:"id"`
	Addr      string            `json:"addr"` // vm:// address of the recording
	Host      string            `json:"host"` // vm:// address of the machine
	StartedNS int64             `json:"started_ns"`
	Framerate int               `json:"framerate"`
	Layers    []string          `json:"layers"`
	Clock     *Clock            `json:"clock,omitempty"`
	Versions  map[string]string `json:"versions"`
	Tape      string            `json:"tape"`
}

// NewID returns a recording id: a UTC timestamp and a random suffix.
func NewID() string {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return strings.ToLower(time.Now().UTC().Format("20060102t150405")) + "-" + hex.EncodeToString(b[:])
}

// tape is the full VHS tape for a recording whose files live under rec and
// whose TUI is started with launch.
func tape(rec, launch, body string) (string, error) {
	var q [4]string
	for i, s := range []string{rec + "/session.gif", rec + "/frames/", rec + "/app.jsonl", launch} {
		var err error
		if q[i], err = vhsString(s); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf(`Output %s
Output %s
Set Shell "bash"
Set FontSize 14
Set Width 1400
Set Height 800
Set Framerate %d
Env SHRIMP_TRACE %s
Hide
Type %s
Enter
Sleep 2s
Show
%s
Hide
Type "q"
Sleep 500ms
`, q[0], q[1], Framerate, q[2], q[3], strings.TrimRight(body, "\n")), nil
}

// vhsString quotes s as a string in a tape. VHS strings have three quote
// characters and no escapes, so one of the three must be absent from s.
func vhsString(s string) (string, error) {
	if strings.ContainsAny(s, "\r\n") {
		return "", fmt.Errorf("%q has a line break in it and cannot go in a tape", s)
	}
	for _, q := range []string{`"`, "`", "'"} {
		if !strings.Contains(s, q) {
			return q + s + q, nil
		}
	}
	return "", fmt.Errorf("%q has all three kinds of quote in it and cannot go in a tape", s)
}

// shellWord quotes s as one word for the shell the tape types into. A path
// with a space, a $ or a quote in it must reach shrimp as it is, not be read
// by bash.
func shellWord(s string) string {
	plain := s != ""
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_./:@%+=,-", r)) {
			plain = false
		}
	}
	if plain {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Run makes one recording and returns its directory and manifest.
func Run(o Options) (string, *Manifest, error) {
	if o.Tape == "" {
		o.Tape = DefaultTape
	}
	id := NewID()
	dir := filepath.Join(o.Out, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", nil, err
	}
	m := &Manifest{
		ID: id, Addr: o.Host.In(id).String(), Host: o.Host.String(),
		StartedNS: time.Now().UnixNano(), Framerate: Framerate, Tape: o.Tape, Versions: map[string]string{},
	}
	var err error
	switch o.Host.Driver {
	case "local":
		err = runLocal(o, dir)
	default:
		err = runDocker(o, dir)
	}
	// What comes back from the capture is files and directories. A link
	// among them could point anywhere on this machine: remove it before
	// anything here reads or writes through it.
	if removed, serr := safefile.Scrub(dir); serr != nil {
		err = errors.Join(err, serr)
	} else if len(removed) > 0 {
		err = errors.Join(err, fmt.Errorf("the capture left %d links or special files, which is not what a recording holds; removed %s", len(removed), strings.Join(removed, ", ")))
	}
	if err != nil {
		if captured(dir) {
			return dir, nil, err // keep what was captured, to look at
		}
		os.RemoveAll(dir)
		return "", nil, err
	}
	for _, v := range []string{"vhs", "bpftrace", "kernel"} {
		if b, err := os.ReadFile(filepath.Join(dir, v+".version")); err == nil {
			m.Versions[v] = strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "clock.json")); err == nil {
		var c Clock
		if json.Unmarshal(b, &c) == nil && c.MonoNS != 0 {
			m.Clock = &c
		}
	}
	for _, l := range vmaddr.Layers {
		if n, _ := LayerFiles(dir, l); n > 0 {
			m.Layers = append(m.Layers, l)
		}
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return dir, m, os.WriteFile(filepath.Join(dir, "manifest.json"), append(b, '\n'), 0o644)
}

// captured reports whether a recording directory holds any layer.
func captured(dir string) bool {
	for _, l := range vmaddr.Layers {
		if n, _ := LayerFiles(dir, l); n > 0 {
			return true
		}
	}
	return false
}

// LayerFiles reports how much of a layer a recording directory holds: app
// screens, rendered frames, or traced writes.
func LayerFiles(dir, layer string) (int, error) {
	switch layer {
	case vmaddr.App:
		return countLines(filepath.Join(dir, "app.jsonl"), "{")
	case vmaddr.EBPF:
		return countLines(filepath.Join(dir, "ebpf.txt"), "W ")
	case vmaddr.VHS:
		m, err := filepath.Glob(filepath.Join(dir, "frames", "frame-text-*.png"))
		return len(m), err
	}
	return 0, fmt.Errorf("unknown layer %q", layer)
}

func countLines(path, prefix string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, prefix) {
			n++
		}
	}
	return n, nil
}

func runLocal(o Options, dir string) error {
	if o.EBPF {
		if runtime.GOOS != "linux" {
			return fmt.Errorf("the ebpf layer needs a Linux kernel and this machine runs %s; record on a Linux VM, e.g. --on vm://colima", runtime.GOOS)
		}
		return fmt.Errorf("the ebpf layer on vm://local is not implemented; record in the capture image, e.g. --on vm://default.docker")
	}
	if _, err := exec.LookPath("vhs"); err != nil {
		return fmt.Errorf("vhs is not installed (https://github.com/charmbracelet/vhs)")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	vec, err := filepath.Abs(o.Vectors)
	if err != nil {
		return err
	}
	text, err := tape(abs, shellWord(self)+" --no-clone "+shellWord(vec), o.Tape)
	if err != nil {
		return err
	}
	tapePath := filepath.Join(abs, "session.tape")
	if err := os.WriteFile(tapePath, []byte(text), 0o644); err != nil {
		return err
	}
	if out, err := exec.Command("vhs", "--version").Output(); err == nil {
		_ = os.WriteFile(filepath.Join(abs, "vhs.version"), out, 0o644)
	}
	return passthrough(exec.Command("vhs", tapePath))
}

// BoxxyGuest is the address of a boxxy guest on Virtualization.framework's
// NAT, which boxxy's own ssh command assumes for the default guest.
const BoxxyGuest = "192.168.64.2"

// GuestSSHEnv overrides BoxxyGuest: the ssh host ([user@]host) of the guest.
const GuestSSHEnv = "BOXXY_GUEST_SSH"

// Docker returns the docker arguments that reach the engine of a machine:
// a docker context for colima and docker, an ssh connection for ssh and
// boxxy (a boxxy guest runs Linux with docker, and boxxy reaches it by ssh).
func Docker(a vmaddr.Addr) ([]string, error) {
	switch a.Driver {
	case "colima":
		if a.Instance == vmaddr.DefaultInstance {
			return []string{"--context", "colima"}, nil
		}
		return []string{"--context", "colima-" + a.Instance}, nil
	case "docker":
		return []string{"--context", a.Instance}, nil
	case "ssh":
		if a.Instance == vmaddr.DefaultInstance {
			return nil, fmt.Errorf("%s: name the ssh host, as in vm://lab.example.com.ssh", a)
		}
		return []string{"-H", "ssh://" + a.Instance}, nil
	case "boxxy":
		// The instance names the guest in boxxy; docker is reached by ssh.
		host := os.Getenv(GuestSSHEnv)
		if host == "" {
			host = BoxxyGuest
		}
		return []string{"-H", "ssh://" + host}, nil
	}
	return nil, fmt.Errorf("%s: no docker engine on a %s machine", a, a.Driver)
}

// upBoxxy makes sure the guest is running, through boxxy's remote API.
func upBoxxy(o Options) error {
	if err := boxxy.CheckName(o.Host.Instance); err != nil {
		return err
	}
	if o.GuestSSH != "" {
		os.Setenv(GuestSSHEnv, o.GuestSSH)
	}
	c := boxxy.New(o.BoxxyAPI)
	fmt.Fprintf(os.Stderr, "boxxy guest %s via %s…\n", o.Host.Instance, c.URL)
	state, err := c.Up(o.Host.Instance, o.BoxxyDefine, 3*time.Minute)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "boxxy guest %s is %s\n", o.Host.Instance, state)
	return nil
}

func runDocker(o Options, dir string) error {
	if o.Host.Driver == "boxxy" {
		if err := upBoxxy(o); err != nil {
			return err
		}
	}
	engine, err := Docker(o.Host)
	if err != nil {
		return err
	}
	docker := func(args ...string) *exec.Cmd {
		return exec.Command("docker", append(append([]string{}, engine...), args...)...)
	}
	build, cleanup, err := buildCommand(o, docker)
	if err != nil {
		return err
	}
	defer cleanup()
	fmt.Fprintf(os.Stderr, "building %s on %s…\n", Image, o.Host)
	if err := passthrough(build); err != nil {
		return fmt.Errorf("building the capture image: %w", err)
	}
	text, err := tape("/rec", "shrimp --no-clone /vectors", o.Tape)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "session.tape"), []byte(text), 0o644); err != nil {
		return err
	}
	// Absolute, so that no path can pass for an option of docker cp.
	vectors, err := filepath.Abs(o.Vectors)
	if err != nil {
		return err
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return err
	}
	name := "shrimp-rec-" + filepath.Base(dir)
	args := []string{"create", "--name", name}
	if o.EBPF {
		args = append(args, "--privileged", "-e", "EBPF=1")
	}
	if err := passthrough(docker(append(args, Image)...)); err != nil {
		return err
	}
	defer func() { _ = docker("rm", "-f", name).Run() }()
	// docker cp rather than bind mounts: the VM may not share these paths.
	if err := passthrough(docker("cp", vectors, name+":/vectors")); err != nil {
		return err
	}
	if err := passthrough(docker("cp", dir, name+":/rec")); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "recording %s…\n", o.Host.In(filepath.Base(dir)))
	if err := passthrough(docker("start", "-a", name)); err != nil {
		return fmt.Errorf("recording: %w", err)
	}
	return passthrough(docker("cp", name+":/rec/.", dir))
}

// buildCommand is the docker build of the capture image: from a source tree
// when o.Src is one, else from the published module at o.Version.
func buildCommand(o Options, docker func(...string) *exec.Cmd) (*exec.Cmd, func(), error) {
	none := func() {}
	if o.Src != "" {
		if _, err := os.Stat(filepath.Join(o.Src, "internal", "record", "vm", "capture.sh")); err != nil {
			return nil, none, fmt.Errorf("--src %s is not the shrimp source tree", o.Src)
		}
		cmd := docker("build", "-q", "-t", Image, "-f", "-", o.Src)
		cmd.Stdin = strings.NewReader(dockerfile)
		return cmd, none, nil
	}
	if o.Version == "" {
		return nil, none, fmt.Errorf("this is a development build, so the capture image must be built from source: pass --src <shrimp source tree>")
	}
	ctx, err := os.MkdirTemp("", "shrimp-capture-")
	if err != nil {
		return nil, none, err
	}
	cleanup := func() { os.RemoveAll(ctx) }
	for name, body := range map[string]string{"capture.sh": captureScript, "writes.bt": writesScript, "Dockerfile": dockerfileModule} {
		if err := os.WriteFile(filepath.Join(ctx, name), []byte(body), 0o644); err != nil {
			cleanup()
			return nil, none, err
		}
	}
	return docker("build", "-q", "-t", Image, "--build-arg", "VERSION="+o.Version, ctx), cleanup, nil
}

func passthrough(cmd *exec.Cmd) error {
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(cmd.Args[:min(len(cmd.Args), 4)], " "), err)
	}
	return nil
}
