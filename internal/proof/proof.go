// Package proof gives a recording a proof:// address: the root of a Merkle
// tree over everything in it. The address pins the recording's exact bytes,
// and a short proof shows that one frame belongs to it.
//
//	proof://<root>                the recording whose tree has this root
//	proof://<root>/<layer>/<seq>  one frame of it
//
// <root> is 64 hex digits of SHA-256. The leaves are, in order: the manifest,
// then every app screen, vhs frame, cursor frame and ebpf write, numbered as
// in vm:// addresses. The tree is the one of RFC 6962 (Certificate
// Transparency) with each leaf's name hashed in, and the root in the address
// also commits to the number of leaves.
//
// A proof:// address says what was recorded, not that the recording is
// honest: whoever made it could have recorded anything.
package proof

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/vmfunc/shrimp/internal/safefile"
	"github.com/vmfunc/shrimp/internal/vmaddr"
)

// Scheme starts every proof address.
const Scheme = "proof://"

// Manifest names the leaf that holds manifest.json. Cursor is the layer name
// of the cursor frames, which have leaves but no vm:// address of their own.
//
// File is the layer name of the leaves that hold whole files.
const (
	Manifest = "manifest"
	Cursor   = "cursor"
	File     = "file"
)

// maxLeaves bounds the size a proof may claim. It is far above any
// recording, and it keeps the arithmetic on sizes from overflowing.
const maxLeaves = 1 << 40

// A Leaf is one item of a recording.
type Leaf struct {
	Name string   // "manifest", or "<layer>/<seq>"
	Data [32]byte // SHA-256 of the item's bytes
}

// Leaves reads the leaves of the recording in dir.
//
//	manifest     manifest.json
//	app/<seq>    one line of app.jsonl
//	vhs/<seq>    a frames/frame-text-*.png file
//	cursor/<seq> the frame-cursor-*.png file of the same number, if there is one
//	ebpf/<seq>   one "W ..." line of ebpf.txt
//	file/<path>  every other file in the directory, whole
//
// Each leaf is one whole file or one whole line, so its hash is what sha256sum
// prints for it. Every file is covered, so no byte of the directory can change
// without changing the root. A link or a special file anywhere in it is an
// error.
func Leaves(dir string) ([]Leaf, error) {
	files, err := safefile.Files(dir) // also refuses links and special files
	if err != nil {
		return nil, err
	}
	m, err := safefile.Read(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("not a recording: %w", err)
	}
	leaves := []Leaf{{Manifest, sha256.Sum256(m)}}
	whole := map[string]bool{"manifest.json": true} // files that are one leaf each
	add := func(layer string, seq int, data []byte) {
		leaves = append(leaves, Leaf{layer + "/" + strconv.Itoa(seq), sha256.Sum256(data)})
	}

	if err := lines(filepath.Join(dir, "app.jsonl"), func(l []byte) bool { return len(bytes.TrimSpace(l)) > 0 }, func(i int, l []byte) { add(vmaddr.App, i, l) }); err != nil {
		return nil, err
	}

	var pngs []string
	for _, f := range files {
		if strings.HasPrefix(f, "frames/frame-text-") && strings.HasSuffix(f, ".png") && strings.Count(f, "/") == 1 {
			pngs = append(pngs, f)
		}
	}
	for i, f := range pngs {
		data, err := safefile.Read(filepath.Join(dir, filepath.FromSlash(f)))
		if err != nil {
			return nil, err
		}
		add(vmaddr.VHS, i, data)
		whole[f] = true
	}
	for i, f := range pngs {
		c := strings.Replace(f, "frame-text-", "frame-cursor-", 1)
		if cur, err := safefile.Read(filepath.Join(dir, filepath.FromSlash(c))); err == nil {
			add(Cursor, i, cur)
			whole[c] = true
		}
	}

	isWrite := func(l []byte) bool { f := bytes.Fields(l); return len(f) >= 5 && string(f[0]) == "W" }
	if err := lines(filepath.Join(dir, "ebpf.txt"), isWrite, func(i int, l []byte) { add(vmaddr.EBPF, i, l) }); err != nil {
		return nil, err
	}

	// Every other file, whole: the gif, the tape, the clock, and app.jsonl
	// and ebpf.txt again, so that the lines that are not frames count too.
	for _, f := range files {
		if whole[f] {
			continue
		}
		data, err := safefile.Read(filepath.Join(dir, filepath.FromSlash(f)))
		if err != nil {
			return nil, err
		}
		leaves = append(leaves, Leaf{File + "/" + f, sha256.Sum256(data)})
	}
	return leaves, nil
}

// lines calls each for the lines of a file that keep accepts, numbered from
// 0, without their line ends. A missing file has no lines.
func lines(path string, keep func([]byte) bool, each func(int, []byte)) error {
	b, err := safefile.Read(path)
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

// Root returns the root that goes in a proof:// address, as hex: a hash of
// the number of leaves and the root of the tree over them.
func Root(leaves []Leaf) string {
	return sized(len(leaves), root(hashAll(leaves)))
}

// sized binds a tree's root to its size. Without this, one audit path fits
// trees of several sizes, and a proof could misstate where its leaf sits.
func sized(n int, tree [32]byte) string {
	h := sha256.New()
	h.Write([]byte{2})
	h.Write(binary.BigEndian.AppendUint64(nil, uint64(n)))
	h.Write(tree[:])
	return hex.EncodeToString(h.Sum(nil))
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
	Size   int      `json:"size"`   // leaves in the tree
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
	if inc.Size < 1 || inc.Size > maxLeaves || len(inc.Path) > 64 {
		return fmt.Errorf("a tree of %d leaves with a path of %d steps is not one shrimp makes", inc.Size, len(inc.Path))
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
	if r := sized(inc.Size, *got); r != a.Root {
		return fmt.Errorf("the path leads to root %s, not %s", r, a.Root)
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
	Leaf string // "", "manifest", "<layer>/<seq>" for app, vhs, cursor and ebpf, or "file/<path>"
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
	if leaf != "" && leaf != Manifest && !validLeaf(leaf) {
		return Addr{}, fmt.Errorf("%q: after the root comes manifest; app, vhs, cursor or ebpf and a frame number; or file and a path", s)
	}
	return Addr{Root: r, Leaf: leaf}, nil
}

// validLeaf reports whether name is "<layer>/<seq>" or "file/<path>".
func validLeaf(name string) bool {
	layer, rest, ok := strings.Cut(name, "/")
	if !ok {
		return false
	}
	if layer == File {
		for _, part := range strings.Split(rest, "/") {
			if part == "" || part == "." || part == ".." || strings.ContainsAny(part, "\\\x00") {
				return false
			}
		}
		return true
	}
	n, err := strconv.Atoi(rest)
	return err == nil && n >= 0 && strconv.Itoa(n) == rest && (layer == vmaddr.App || layer == vmaddr.VHS || layer == Cursor || layer == vmaddr.EBPF)
}

func (a Addr) String() string {
	if a.Leaf == "" {
		return Scheme + a.Root
	}
	return Scheme + a.Root + "/" + a.Leaf
}
