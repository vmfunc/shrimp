// Package proof gives a recording a proof:// address: the root of a Merkle
// tree over everything in it. The address pins the recording's exact bytes,
// and a short proof shows that one frame belongs to it.
//
//	proof://<root>                the recording whose tree has this root
//	proof://<root>/<layer>/<seq>  one frame of it
//
// <root> is 64 hex digits of SHA-256. The leaves are, in order: the manifest,
// then every app screen, vhs frame and ebpf write, numbered as in vm://
// addresses. The tree is the one of RFC 6962 (Certificate Transparency),
// with the leaf's name hashed in.
//
// A proof:// address says what was recorded, not that the recording is
// honest: whoever made it could have recorded anything.
package proof

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/vmfunc/shrimp/internal/vmaddr"
)

// Scheme starts every proof address.
const Scheme = "proof://"

// Manifest names the leaf that holds manifest.json.
const Manifest = "manifest"

// A Leaf is one item of a recording.
type Leaf struct {
	Name string   // "manifest", or "<layer>/<seq>"
	Data [32]byte // SHA-256 of the item's bytes
}

// Leaves reads the leaves of the recording in dir.
//
//	manifest     manifest.json
//	app/<seq>    one line of app.jsonl
//	vhs/<seq>    frame-text-N.png followed by frame-cursor-N.png
//	ebpf/<seq>   one "W ..." line of ebpf.txt
func Leaves(dir string) ([]Leaf, error) {
	m, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("not a recording: %w", err)
	}
	leaves := []Leaf{{Manifest, sha256.Sum256(m)}}
	add := func(layer string, seq int, data []byte) {
		leaves = append(leaves, Leaf{layer + "/" + strconv.Itoa(seq), sha256.Sum256(data)})
	}

	if err := lines(filepath.Join(dir, "app.jsonl"), func(l []byte) bool { return len(bytes.TrimSpace(l)) > 0 }, func(i int, l []byte) { add(vmaddr.App, i, l) }); err != nil {
		return nil, err
	}

	pngs, _ := filepath.Glob(filepath.Join(dir, "frames", "frame-text-*.png"))
	sort.Strings(pngs)
	for i, p := range pngs {
		data, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		if cur, err := os.ReadFile(strings.Replace(p, "frame-text-", "frame-cursor-", 1)); err == nil {
			data = append(data, cur...)
		}
		add(vmaddr.VHS, i, data)
	}

	isWrite := func(l []byte) bool { f := bytes.Fields(l); return len(f) >= 5 && string(f[0]) == "W" }
	if err := lines(filepath.Join(dir, "ebpf.txt"), isWrite, func(i int, l []byte) { add(vmaddr.EBPF, i, l) }); err != nil {
		return nil, err
	}
	return leaves, nil
}

// lines calls each for the lines of a file that keep accepts, numbered from
// 0, without their line ends. A missing file has no lines.
func lines(path string, keep func([]byte) bool, each func(int, []byte)) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	n := 0
	for _, l := range bytes.Split(b, []byte("\n")) {
		l = bytes.TrimRight(l, "\r")
		if keep(l) {
			each(n, l)
			n++
		}
	}
	return nil
}

func leafHash(l Leaf) [32]byte {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write([]byte(l.Name))
	h.Write([]byte{0})
	h.Write(l.Data[:])
	return [32]byte(h.Sum(nil))
}

func nodeHash(l, r [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(l[:])
	h.Write(r[:])
	return [32]byte(h.Sum(nil))
}

// split is the largest power of two smaller than n, for n > 1.
func split(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}

func root(hashes [][32]byte) [32]byte {
	if len(hashes) == 1 {
		return hashes[0]
	}
	k := split(len(hashes))
	return nodeHash(root(hashes[:k]), root(hashes[k:]))
}

// path is the audit path of leaf i: its sibling subtrees, nearest first.
func path(hashes [][32]byte, i int) [][32]byte {
	if len(hashes) == 1 {
		return nil
	}
	k := split(len(hashes))
	if i < k {
		return append(path(hashes[:k], i), root(hashes[k:]))
	}
	return append(path(hashes[k:], i-k), root(hashes[:k]))
}

// Root returns the root of the tree over leaves, as hex.
func Root(leaves []Leaf) string {
	r := root(hashAll(leaves))
	return hex.EncodeToString(r[:])
}

func hashAll(leaves []Leaf) [][32]byte {
	out := make([][32]byte, len(leaves))
	for i, l := range leaves {
		out[i] = leafHash(l)
	}
	return out
}

// Inclusion shows that one leaf is in the tree with a root. It stands on its
// own: checking it needs neither the recording nor shrimp.
type Inclusion struct {
	Proof  string   `json:"proof"`  // proof://<root>/<layer>/<seq>
	VM     string   `json:"vm"`     // the frame's vm:// address, when known
	Leaf   string   `json:"leaf"`   // the leaf's name
	SHA256 string   `json:"sha256"` // of the leaf's bytes
	Index  int      `json:"index"`  // the leaf's position in the tree
	Size   int      `json:"size"`   // leaves in the tree, as the prover says; only the path's shape is checked
	Path   []string `json:"path"`   // sibling hashes, nearest first
}

// Include builds the inclusion proof of the leaf called name.
func Include(leaves []Leaf, name string) (*Inclusion, error) {
	for i, l := range leaves {
		if l.Name != name {
			continue
		}
		hashes := hashAll(leaves)
		inc := &Inclusion{
			Proof: Scheme + Root(leaves) + "/" + name, Leaf: name,
			SHA256: hex.EncodeToString(l.Data[:]), Index: i, Size: len(leaves),
		}
		for _, h := range path(hashes, i) {
			inc.Path = append(inc.Path, hex.EncodeToString(h[:]))
		}
		return inc, nil
	}
	return nil, fmt.Errorf("the recording has no %s", name)
}

// Verify checks an inclusion proof against the root in its own address.
func (inc *Inclusion) Verify() error {
	a, err := Parse(inc.Proof)
	if err != nil {
		return err
	}
	if a.Leaf != inc.Leaf {
		return fmt.Errorf("the proof is for %s but its address names %q", inc.Leaf, a.Leaf)
	}
	var data [32]byte
	if b, err := hex.DecodeString(inc.SHA256); err != nil || len(b) != 32 {
		return fmt.Errorf("sha256 is not 64 hex digits")
	} else {
		copy(data[:], b)
	}
	if inc.Index < 0 || inc.Index >= inc.Size {
		return fmt.Errorf("index %d is outside a tree of %d leaves", inc.Index, inc.Size)
	}
	sibs := make([][32]byte, len(inc.Path))
	for i, s := range inc.Path {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			return fmt.Errorf("path entry %d is not 64 hex digits", i)
		}
		copy(sibs[i][:], b)
	}
	got, rest := climb(leafHash(Leaf{inc.Leaf, data}), inc.Index, inc.Size, sibs)
	if got == nil || len(rest) != 0 {
		return fmt.Errorf("the path does not fit a tree of %d leaves", inc.Size)
	}
	if hex.EncodeToString(got[:]) != a.Root {
		return fmt.Errorf("the path leads to root %s, not %s", hex.EncodeToString(got[:]), a.Root)
	}
	return nil
}

// climb recomputes the root of a tree of n leaves from leaf i and its audit
// path. It returns nil when the path is too short.
func climb(h [32]byte, i, n int, sibs [][32]byte) (*[32]byte, [][32]byte) {
	if n == 1 {
		return &h, sibs
	}
	k := split(n)
	var sub *[32]byte
	if i < k {
		sub, sibs = climb(h, i, k, sibs)
	} else {
		sub, sibs = climb(h, i-k, n-k, sibs)
	}
	if sub == nil || len(sibs) == 0 {
		return nil, nil
	}
	var out [32]byte
	if i < k {
		out = nodeHash(*sub, sibs[0])
	} else {
		out = nodeHash(sibs[0], *sub)
	}
	return &out, sibs[1:]
}

// Addr is a parsed proof:// address.
type Addr struct {
	Root string // 64 hex digits
	Leaf string // "", "manifest" or "<layer>/<seq>"
}

var rootRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Parse reads a proof:// address.
func Parse(s string) (Addr, error) {
	rest, ok := strings.CutPrefix(s, Scheme)
	if !ok {
		return Addr{}, fmt.Errorf("%q: a proof address starts with %s", s, Scheme)
	}
	r, leaf, _ := strings.Cut(strings.TrimSuffix(rest, "/"), "/")
	if !rootRE.MatchString(r) {
		return Addr{}, fmt.Errorf("%q: the root must be 64 lowercase hex digits", s)
	}
	if leaf != "" && leaf != Manifest {
		layer, seq, ok := strings.Cut(leaf, "/")
		n, err := strconv.Atoi(seq)
		if !ok || err != nil || n < 0 || strconv.Itoa(n) != seq || (layer != vmaddr.App && layer != vmaddr.VHS && layer != vmaddr.EBPF) {
			return Addr{}, fmt.Errorf("%q: after the root comes manifest, or app, vhs or ebpf and a frame number", s)
		}
	}
	return Addr{Root: r, Leaf: leaf}, nil
}

func (a Addr) String() string {
	if a.Leaf == "" {
		return Scheme + a.Root
	}
	return Scheme + a.Root + "/" + a.Leaf
}
