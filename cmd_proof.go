package main

import (
	"crypto/sha256"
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
	leafFlag := fs.String("leaf", "", "prove this leaf of the recording: manifest; app, vhs, cursor or ebpf and a number, as cursor/70; or file and a path, as file/session.gif")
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
	if *leafFlag != "" {
		if leaf != "" {
			return fmt.Errorf("%s already names a frame; drop --leaf or give the recording", pos[0])
		}
		leaf = *leafFlag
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
	if addr != nil && addr.Kind() == "frame" {
		inc.VM = addr.String()
	}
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
	return fmt.Sprintf("manifest, app %d, vhs %d, cursor %d, ebpf %d, other files %d", n[vmaddr.App], n[vmaddr.VHS], n[proof.Cursor], n[vmaddr.EBPF], n[proof.File])
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	recordings := fs.String("recordings", "recordings", "directory of recordings, as record -o")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: shrimp verify [flags] proof://root vm://host/recording | dir
       shrimp verify [flags] frame-proof.json [file] [proof://root]

The first form recomputes a recording's proof:// address and compares.

The second checks a frame proof made by `+"`shrimp prove`"+`; it needs only that
file. A proof file names its own root, so on its own this shows only that the
file is consistent. Pass the proof:// address you trust to check against it.
Given the frame's own file too, a PNG for vhs and cursor frames, it also checks
that the proof is about those bytes.

flags:
`)
		fs.PrintDefaults()
	}
	var roots, others []string
	for _, a := range parse(fs, args) {
		if strings.HasPrefix(a, proof.Scheme) {
			roots = append(roots, a)
		} else {
			others = append(others, a)
		}
	}
	if len(roots) > 1 || len(others) < 1 || len(others) > 2 {
		fs.Usage()
		return fmt.Errorf("give a proof:// address and a recording, or a frame proof file")
	}
	var trusted *proof.Addr
	if len(roots) == 1 {
		a, err := proof.Parse(roots[0])
		if err != nil {
			return err
		}
		trusted = &a
	}

	// A recording, by address or by directory.
	if info, err := os.Stat(others[0]); strings.HasPrefix(others[0], vmaddr.Scheme+"://") || (err == nil && info.IsDir()) {
		if trusted == nil || len(others) != 1 {
			return fmt.Errorf("to check a recording, give its proof:// address and the recording")
		}
		if trusted.Leaf != "" {
			return fmt.Errorf("%s names one frame; give the recording's address, %s%s", trusted, proof.Scheme, trusted.Root)
		}
		dir, _, _, err := recordingDir(others[0], *recordings)
		if err != nil {
			return err
		}
		leaves, err := proof.Leaves(dir)
		if err != nil {
			return err
		}
		if got := proof.Root(leaves); got != trusted.Root {
			return fmt.Errorf("NOT verified: %s is %s%s", dir, proof.Scheme, got)
		}
		fmt.Printf("verified: %s is %s\n  %d leaves: %s\n", dir, trusted, len(leaves), leafCounts(leaves))
		return nil
	}

	// A frame proof.
	b, err := os.ReadFile(others[0])
	if err != nil {
		return err
	}
	var inc proof.Inclusion
	if err := json.Unmarshal(b, &inc); err != nil {
		return fmt.Errorf("%s is not a frame proof: %w", others[0], err)
	}
	if err := inc.Verify(); err != nil {
		return fmt.Errorf("NOT verified: %w", err)
	}
	own, _ := proof.Parse(inc.Proof) // Verify parsed it already
	if trusted != nil && (trusted.Root != own.Root || (trusted.Leaf != "" && trusted.Leaf != own.Leaf)) {
		return fmt.Errorf("NOT verified: the proof is for %s, not %s", inc.Proof, trusted)
	}
	if len(others) == 2 {
		data, err := os.ReadFile(others[1])
		if err != nil {
			return err
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != inc.SHA256 {
			return fmt.Errorf("NOT verified: %s has sha256 %s, and the proof is about %s", others[1], got, inc.SHA256)
		}
	}
	word := "verified"
	if trusted == nil {
		word = "consistent"
	}
	fmt.Printf("%s: %s\n  bytes with sha256 %s are leaf %d of %d (%s)\n", word, inc.Proof, inc.SHA256, inc.Index, inc.Size, inc.Leaf)
	if len(others) == 2 {
		fmt.Printf("  %s is those bytes\n", others[1])
	}
	if trusted == nil {
		fmt.Printf("  the root is the one the proof file names; pass the proof:// address you trust to check against it\n")
	}
	return nil
}
