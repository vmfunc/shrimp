package llm

import (
	_ "embed"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/vmfunc/shrimp/internal/record"
	"github.com/vmfunc/shrimp/internal/vmaddr"
)

//go:embed vm/Dockerfile
var opencodeDockerfile string

//go:embed vm/opencode-entry.sh
var opencodeEntry string

// Names of what Up starts on the machine.
const (
	Server        = "shrimp-llm"      // the ollama container
	Volume        = "shrimp-llm"      // its models, kept across restarts
	OpencodeImage = "shrimp-opencode" // opencode, set up for Server
	DefaultModel  = "qwen2.5:0.5b"
	// HostPort is where the model server is published on this machine: not
	// 11434, so a native ollama can run beside it.
	HostPort = 11435
)

// URL is the OpenAI-compatible base of the model server, from this machine.
func URL() string { return fmt.Sprintf("http://127.0.0.1:%d/v1", HostPort) }

func docker(host vmaddr.Addr, args ...string) (*exec.Cmd, error) {
	engine, err := record.Docker(host)
	if err != nil {
		return nil, err
	}
	return exec.Command("docker", append(append([]string{}, engine...), args...)...), nil
}

func run(host vmaddr.Addr, args ...string) error {
	cmd, err := docker(host, args...)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker %s: %w", strings.Join(args[:min(2, len(args))], " "), err)
	}
	return nil
}

// Up starts ollama on host (if it is not running), pulls model, and waits
// until the server answers. Its port is published on loopback only.
func Up(host vmaddr.Addr, model string) error {
	if host.Driver == "local" {
		return fmt.Errorf("vm://local runs no containers; start a model server yourself (ollama serve) and pass --llm http://127.0.0.1:11434/v1 to query")
	}
	check, err := docker(host, "inspect", "-f", "{{.State.Running}}", Server)
	if err != nil {
		return err
	}
	out, _ := check.Output()
	switch strings.TrimSpace(string(out)) {
	case "true":
	case "false":
		if err := run(host, "start", Server); err != nil {
			return err
		}
	default:
		fmt.Fprintf(os.Stderr, "starting ollama on %s…\n", host)
		if err := run(host, "run", "-d", "--name", Server, "--restart", "unless-stopped",
			"-p", fmt.Sprintf("127.0.0.1:%d:11434", HostPort), "-v", Volume+":/root/.ollama", "ollama/ollama:latest"); err != nil {
			return err
		}
	}
	if err := wait(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "pulling %s…\n", model)
	return run(host, "exec", Server, "ollama", "pull", model)
}

func wait() error {
	url := fmt.Sprintf("http://127.0.0.1:%d/api/version", HostPort)
	for range 60 {
		if resp, err := http.Get(url); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return nil
			}
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("the model server did not answer on %s in 60s", url)
}

// Down stops and removes the server; the models stay in the volume.
func Down(host vmaddr.Addr) error {
	return run(host, "rm", "-f", Server)
}

// Opencode runs opencode on host, in the model server's network, with
// args. It builds the opencode image on first use.
func Opencode(host vmaddr.Addr, model, workdir string, args []string) error {
	ctx, err := os.MkdirTemp("", "shrimp-opencode-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(ctx)
	if err := os.WriteFile(filepath.Join(ctx, "Dockerfile"), []byte(opencodeDockerfile), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(ctx, "opencode-entry.sh"), []byte(opencodeEntry), 0o644); err != nil {
		return err
	}
	if err := run(host, "build", "-q", "-t", OpencodeImage, ctx); err != nil {
		return err
	}
	runArgs := []string{"run", "--rm", "--network", "container:" + Server,
		"-e", "LLM_URL=http://127.0.0.1:11434/v1", "-e", "LLM_MODEL=" + model}
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		runArgs = append(runArgs, "-it")
	}
	name := "shrimp-opencode-" + fmt.Sprint(time.Now().Unix())
	runArgs = append(runArgs, "--name", name, OpencodeImage)
	if workdir != "" {
		// Copy the work in rather than mount it: the VM may not share this path.
		create, err := docker(host, append([]string{"create"}, runArgs[1:]...)...)
		if err != nil {
			return err
		}
		create.Args = append(create.Args, args...)
		create.Stderr = os.Stderr
		if err := create.Run(); err != nil {
			return fmt.Errorf("docker create: %w", err)
		}
		defer func() { _ = run(host, "rm", "-f", name) }()
		if err := run(host, "cp", workdir+"/.", name+":/work"); err != nil {
			return err
		}
		start := []string{"start", "-a"}
		if len(runArgs) > 0 && contains(runArgs, "-it") {
			start = append(start, "-i")
		}
		cmd, err := docker(host, append(start, name)...)
		if err != nil {
			return err
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		return cmd.Run()
	}
	cmd, err := docker(host, append(runArgs, args...)...)
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
