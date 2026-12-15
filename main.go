// Command shrimp browses the Wycheproof cryptographic test vectors.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/vmfunc/shrimp/internal/boxxy"
	"github.com/vmfunc/shrimp/internal/proof"
	"github.com/vmfunc/shrimp/internal/record"
	"github.com/vmfunc/shrimp/internal/store"
	"github.com/vmfunc/shrimp/internal/ui"
	"github.com/vmfunc/shrimp/internal/vectors"
	"github.com/vmfunc/shrimp/internal/vmaddr"
)

const usage = `shrimp browses the Wycheproof test vectors (github.com/C2SP/wycheproof).

usage: shrimp [flags] [dir]                     browse the vectors
       shrimp record [flags] [dir]              record a session: app, vhs and ebpf layers
       shrimp export [flags] [dir]              vectors and recordings into an encrypted DuckDB file
       shrimp query [flags] db [sql|vm://addr]  query that file, with rvbbit semantic SQL loaded
       shrimp llm up|down|opencode|url          local models and opencode on a VM, for free tokens
       shrimp prove vm://addr                   a recording's proof:// address, or a proof of one frame
       shrimp verify proof://root vm://addr     check a recording against its proof:// address

Each command takes -h. shrimp version prints the version.

dir is a Wycheproof checkout or a directory of vector files. Without it:
$WYCHEPROOF_DIR, then ./wycheproof or ../wycheproof, then a clone kept in the
user cache directory, made on first run.

flags:
`

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "shrimp:", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "record":
			return cmdRecord(os.Args[2:])
		case "export":
			return cmdExport(os.Args[2:])
		case "query":
			return cmdQuery(os.Args[2:])
		case "llm":
			return cmdLLM(os.Args[2:])
		case "prove":
			return cmdProve(os.Args[2:])
		case "verify":
			return cmdVerify(os.Args[2:])
		case "version", "--version", "-version", "-v":
			fmt.Println(versionString())
			return nil
		case "clock": // used inside the capture image
			c, err := record.Now()
			if err != nil {
				return err
			}
			return json.NewEncoder(os.Stdout).Encode(c)
		}
	}
	fs := flag.NewFlagSet("shrimp", flag.ExitOnError)
	update := fs.Bool("update", false, "git pull the checkout before starting")
	noClone := fs.Bool("no-clone", false, "fail instead of cloning when no vectors are found")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), usage)
		fs.PrintDefaults()
	}
	pos := parse(fs, os.Args[1:])
	if len(pos) > 1 {
		return fmt.Errorf("one directory at most, got %d", len(pos))
	}
	dir, err := vectorDir(arg(pos, 0), *noClone)
	if err != nil {
		return err
	}
	if *update {
		if err := vectors.Update(dir); err != nil {
			return err
		}
	}
	var tracer *ui.Tracer
	if path := os.Getenv("SHRIMP_TRACE"); path != "" {
		if tracer, err = ui.NewTracer(path); err != nil {
			return err
		}
		defer tracer.Close()
	}
	_, err = tea.NewProgram(ui.New(dir, tracer).SetMotion(ui.MotionFromEnv())).Run()
	return err
}

// vectorDir finds the vectors, cloning them when there are none.
func vectorDir(arg string, noClone bool) (string, error) {
	dir, found, err := vectors.Locate(arg)
	if err != nil || found {
		return dir, err
	}
	if noClone {
		return "", fmt.Errorf("no Wycheproof vectors found; pass a checkout or set WYCHEPROOF_DIR")
	}
	fmt.Fprintf(os.Stderr, "no Wycheproof vectors found; cloning %s into %s\n", vectors.Repo, dir)
	if err := vectors.Clone(dir); err != nil {
		return "", err
	}
	d, ok := vectors.VectorDir(dir)
	if !ok {
		return "", fmt.Errorf("%s: cloned, but it holds no vector files", dir)
	}
	return d, nil
}

func cmdRecord(args []string) error {
	fs := flag.NewFlagSet("record", flag.ExitOnError)
	on := fs.String("on", "vm://local", "machine to record on, as a vm:// address: vm://local, vm://colima, vm://<profile>.colima, vm://<context>.docker, vm://<host>.ssh, vm://<guest>.boxxy")
	out := fs.String("o", "recordings", "directory that gets one subdirectory per recording")
	tapeFile := fs.String("tape", "", "file of VHS commands to play in the TUI (default: a short tour)")
	ebpf := fs.Bool("ebpf", false, "also capture every write(2) to the terminal with eBPF; needs a Linux machine")
	src := fs.String("src", "", "shrimp source tree to build the capture image from (default: the published module at this release's version; required for development builds)")
	boxxyAPI := fs.String("boxxy-api", "", "with vm://<guest>.boxxy: boxxy's remote API, boxxy serve (default "+boxxy.DefaultAPI+", or $BOXXY_API)")
	boxxyGuest := fs.String("boxxy-guest", "", "with vm://<guest>.boxxy: file of boxxy forms that define the guest, sent if boxxy has none of that name")
	guestSSH := fs.String("guest-ssh", "", "with vm://<guest>.boxxy: [user@]host of the guest, for docker over ssh (default "+record.BoxxyGuest+", or $"+record.GuestSSHEnv+")")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "usage: shrimp record [flags] [dir]\n\nRecords the TUI with VHS. Layers, by depth: app (screens the program drew),\nvhs (frames the terminal rendered), ebpf (bytes the kernel carried).\n\nflags:\n")
		fs.PrintDefaults()
	}
	pos := parse(fs, args)
	host, err := vmaddr.Parse(*on)
	if err != nil {
		return err
	}
	if host.Kind() != "host" {
		return fmt.Errorf("--on %s: want a machine, as in vm://colima", *on)
	}
	dir, err := vectorDir(arg(pos, 0), false)
	if err != nil {
		return err
	}
	o := record.Options{Host: host, Vectors: dir, Out: *out, EBPF: *ebpf, Src: *src, Version: releaseVersion(), BoxxyAPI: *boxxyAPI, GuestSSH: *guestSSH}
	if o.BoxxyAPI == "" {
		o.BoxxyAPI = os.Getenv("BOXXY_API")
	}
	if *boxxyGuest != "" {
		b, err := os.ReadFile(*boxxyGuest)
		if err != nil {
			return err
		}
		o.BoxxyDefine = string(b)
	}
	if *tapeFile != "" {
		b, err := os.ReadFile(*tapeFile)
		if err != nil {
			return err
		}
		o.Tape = string(b)
	}
	rec, m, err := record.Run(o)
	if err != nil {
		return err
	}
	fmt.Printf("%s\n  %s\n", m.Addr, rec)
	if leaves, err := proof.Leaves(rec); err == nil {
		fmt.Printf("  %s%s\n", proof.Scheme, proof.Root(leaves))
	}
	for _, l := range m.Layers {
		n, _ := record.LayerFiles(rec, l)
		fmt.Printf("  %-5s %d frames\n", l, n)
	}
	return nil
}

// parse reads flags wherever they appear among the arguments, so a flag
// may follow the SQL or the directory. "--" ends the flags.
func parse(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		_ = fs.Parse(args)
		rest := fs.Args()
		// flag stops at "--" and drops it: everything after is positional.
		if used := len(args) - len(rest); used > 0 && args[used-1] == "--" {
			return append(pos, rest...)
		}
		if len(rest) == 0 {
			return pos
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func arg(pos []string, i int) string {
	if i < len(pos) {
		return pos[i]
	}
	return ""
}

// storeAvailable says whether this build has DuckDB (export and query).
const storeAvailable = store.Available
