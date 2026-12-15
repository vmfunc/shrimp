package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vmfunc/shrimp/internal/proof"
	"github.com/vmfunc/shrimp/internal/vmaddr"
)

// recordingDir finds the directory of the recording that s names: a vm://
// address of a recording or one of its frames, or the directory itself. It
// also returns the leaf a frame address names.
func recordingDir(s, recordings string) (dir, leaf string, addr *vmaddr.Addr, err error) {
	if !strings.HasPrefix(s, vmaddr.Scheme+"://") {
		return s, "", nil, nil
	}
	a, err := vmaddr.Parse(s)
	if err != nil {
		return "", "", nil, err
	}
	switch a.Kind() {
	case "frame":
		leaf = fmt.Sprintf("%s/%d", a.Layer, a.Seq)
	case "recording":
	default:
		return "", "", nil, fmt.Errorf("%s names a %s; give a recording or one of its frames", s, a.Kind())
	}
	return filepath.Join(recordings, a.Recording), leaf, &a, nil
}

func cmdProve(args []string) error {
	fs := flag.NewFlagSet("prove", flag.ExitOnError)
	recordings := fs.String("recordings", "recordings", "directory of recordings, as record -o")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: shrimp prove [flags] vm://host/recording[/layer/seq] | dir

For a recording, prints its proof:// address: the root of a Merkle tree over
its manifest and every frame. Any change to the recording changes the address.

For one frame, prints a proof that the frame belongs to the recording, as
JSON. `+"`shrimp verify`"+` checks it without the recording.

The address says what was recorded, not that the recording is honest.

flags:
`)
		fs.PrintDefaults()
	}
	pos := parse(fs, args)
	if len(pos) != 1 {
		fs.Usage()
		return fmt.Errorf("one recording or frame, got %d arguments", len(pos))
	}
	dir, leaf, addr, err := recordingDir(pos[0], *recordings)
	if err != nil {
		return err
	}
	leaves, err := proof.Leaves(dir)
	if err != nil {
		return err
	}
	if leaf == "" {
		fmt.Printf("%s%s\n", proof.Scheme, proof.Root(leaves))
		fmt.Fprintf(os.Stderr, "  %d leaves: %s\n", len(leaves), leafCounts(leaves))
		return nil
	}
	inc, err := proof.Include(leaves, leaf)
	if err != nil {
		return err
	}
	inc.VM = addr.String()
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(inc)
}

func leafCounts(leaves []proof.Leaf) string {
	n := map[string]int{}
	for _, l := range leaves {
		layer, _, _ := strings.Cut(l.Name, "/")
		n[layer]++
	}
	return fmt.Sprintf("manifest, app %d, vhs %d, ebpf %d", n[vmaddr.App], n[vmaddr.VHS], n[vmaddr.EBPF])
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	recordings := fs.String("recordings", "recordings", "directory of recordings, as record -o")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: shrimp verify [flags] proof://root vm://host/recording | dir
       shrimp verify [flags] frame-proof.json

The first form recomputes a recording's proof:// address and compares.
The second checks a frame proof made by `+"`shrimp prove`"+`; it needs only the file.

flags:
`)
		fs.PrintDefaults()
	}
	pos := parse(fs, args)
	switch {
	case len(pos) == 1 && !strings.HasPrefix(pos[0], proof.Scheme):
		b, err := os.ReadFile(pos[0])
		if err != nil {
			return err
		}
		var inc proof.Inclusion
		if err := json.Unmarshal(b, &inc); err != nil {
			return fmt.Errorf("%s: %w", pos[0], err)
		}
		if err := inc.Verify(); err != nil {
			return fmt.Errorf("NOT verified: %w", err)
		}
		fmt.Printf("verified: %s\n  bytes with sha256 %s are leaf %d (%s) of that recording\n", inc.Proof, inc.SHA256, inc.Index, inc.Leaf)
		return nil
	case len(pos) == 2:
		want, err := proof.Parse(pos[0])
		if err != nil {
			return err
		}
		if want.Leaf != "" {
			return fmt.Errorf("%s names one frame; give the recording's address, %s%s", pos[0], proof.Scheme, want.Root)
		}
		dir, _, _, err := recordingDir(pos[1], *recordings)
		if err != nil {
			return err
		}
		leaves, err := proof.Leaves(dir)
		if err != nil {
			return err
		}
		if got := proof.Root(leaves); got != want.Root {
			return fmt.Errorf("NOT verified: %s is %s%s", dir, proof.Scheme, got)
		}
		fmt.Printf("verified: %s is %s\n  %d leaves: %s\n", dir, want, len(leaves), leafCounts(leaves))
		return nil
	}
	fs.Usage()
	return fmt.Errorf("give a proof:// address and a recording, or a frame proof file")
}
