package proof

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func leavesN(n int) []Leaf {
	out := []Leaf{{Manifest, sha256.Sum256([]byte("m"))}}
	for i := 1; i < n; i++ {
		out = append(out, Leaf{fmt.Sprintf("app/%d", i-1), sha256.Sum256([]byte{byte(i), byte(i >> 8)})})
	}
	return out
}

func TestInclusionEverySize(t *testing.T) {
	for n := 1; n <= 70; n++ {
		leaves := leavesN(n)
		root := Root(leaves)
		for _, l := range leaves {
			inc, err := Include(leaves, l.Name)
			if err != nil {
				t.Fatal(err)
			}
			if err := inc.Verify(); err != nil {
				t.Fatalf("n=%d %s: %v", n, l.Name, err)
			}
			if inc.Proof != Scheme+root+"/"+l.Name {
				t.Fatalf("address %s", inc.Proof)
			}
		}
	}
}

func TestTamperedProofsFail(t *testing.T) {
	leaves := leavesN(13)
	fresh := func() *Inclusion { inc, _ := Include(leaves, "app/4"); return inc }
	for name, tamper := range map[string]func(*Inclusion){
		"data":       func(i *Inclusion) { i.SHA256 = "00" + i.SHA256[2:] },
		"index":      func(i *Inclusion) { i.Index++ },
		"size":       func(i *Inclusion) { i.Size++ }, // the path still fits; the root must not
		"path":       func(i *Inclusion) { i.Path[1] = i.Path[0] },
		"short path": func(i *Inclusion) { i.Path = i.Path[1:] },
		"long path":  func(i *Inclusion) { i.Path = append(i.Path, i.Path[0]) },
		"leaf name":  func(i *Inclusion) { i.Leaf = "app/5" },
		"both names": func(i *Inclusion) { i.Leaf = "app/5"; i.Proof = i.Proof[:len(i.Proof)-1] + "5" },
		"root":       func(i *Inclusion) { i.Proof = Scheme + "0" + i.Proof[len(Scheme)+1:] },
	} {
		inc := fresh()
		tamper(inc)
		if inc.Verify() == nil {
			t.Errorf("a proof with a changed %s verified", name)
		}
	}
	if err := fresh().Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestRootChangesWithAnyLeaf(t *testing.T) {
	a := leavesN(9)
	b := leavesN(9)
	b[3].Name = "vhs/2" // same bytes under another name
	c := leavesN(9)
	c[8], c[7] = c[7], c[8] // same leaves in another order
	if Root(a) == Root(b) || Root(a) == Root(c) || Root(a) == Root(leavesN(10)) {
		t.Fatal("different recordings share a root")
	}
}

func TestLeavesOfARecording(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("manifest.json", `{"id":"r"}`)
	write("app.jsonl", "{\"seq\":0}\n{\"seq\":1}\n\n")
	write("ebpf.txt", "Attaching 1 probe...\nREADY\nW 1 2 1 3 61 62 63\nW 2 2 1 1 64\n")
	write("frames/frame-text-00000.png", "T0")
	write("frames/frame-cursor-00000.png", "C0")
	write("frames/frame-text-00001.png", "T1")
	leaves, err := Leaves(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, l := range leaves {
		names = append(names, l.Name)
	}
	if got, want := fmt.Sprint(names), "[manifest app/0 app/1 vhs/0 vhs/1 cursor/0 ebpf/0 ebpf/1 file/app.jsonl file/ebpf.txt]"; got != want {
		t.Fatalf("leaves %s, want %s", got, want)
	}
	if leaves[3].Data != sha256.Sum256([]byte("T0")) || leaves[5].Data != sha256.Sum256([]byte("C0")) || leaves[6].Data != sha256.Sum256([]byte("W 1 2 1 3 61 62 63")) {
		t.Fatal("a leaf does not hash the bytes the documentation says")
	}
	before := Root(leaves)
	write("frames/frame-cursor-00000.png", "C1")
	if after, _ := Leaves(dir); Root(after) == before {
		t.Fatal("changing a cursor frame kept the root")
	}
	// Bytes moved from one frame file to the next must not go unnoticed.
	write("frames/frame-cursor-00000.png", "C0")
	write("frames/frame-text-00000.png", "T0C")
	write("frames/frame-cursor-00000.png", "0")
	if after, _ := Leaves(dir); Root(after) == before {
		t.Fatal("moving bytes between two frame files kept the root")
	}
	if _, err := Leaves(t.TempDir()); err == nil {
		t.Fatal("an empty directory passed for a recording")
	}

	// No byte of the directory is outside the tree: not a blank line, not a
	// line ending, not a line of the trace that is no write, not another file.
	write("frames/frame-text-00000.png", "T0")
	write("frames/frame-cursor-00000.png", "C0")
	fresh, _ := Leaves(dir)
	if Root(fresh) != before {
		t.Fatal("restoring the files did not restore the root")
	}
	for name, edit := range map[string]func(){
		"a blank line":       func() { write("app.jsonl", "{\"seq\":0}\n\n{\"seq\":1}\n\n") },
		"a line ending":      func() { write("app.jsonl", "{\"seq\":0}\r\n{\"seq\":1}\n\n") },
		"a line of no write": func() { write("ebpf.txt", "Attaching 2 probes...\nREADY\nW 1 2 1 3 61 62 63\nW 2 2 1 1 64\n") },
		"another file":       func() { write("session.gif", "GIF89a") },
		"a file in frames":   func() { write("frames/notes.txt", "x") },
	} {
		edit()
		after, err := Leaves(dir)
		if err != nil || Root(after) == before {
			t.Errorf("%s changed nothing: %v", name, err)
		}
		os.Remove(filepath.Join(dir, "session.gif"))
		os.Remove(filepath.Join(dir, "frames", "notes.txt"))
		write("app.jsonl", "{\"seq\":0}\n{\"seq\":1}\n\n")
		write("ebpf.txt", "Attaching 1 probe...\nREADY\nW 1 2 1 3 61 62 63\nW 2 2 1 1 64\n")
	}

	// A link is refused, wherever it is.
	if err := os.Symlink("/etc/hosts", filepath.Join(dir, "frames", "frame-text-00009.png")); err == nil {
		if _, err := Leaves(dir); err == nil {
			t.Error("a recording with a link in it was read")
		}
	}
}

func TestParse(t *testing.T) {
	r := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	for _, s := range []string{Scheme + r, Scheme + r + "/manifest", Scheme + r + "/vhs/60", Scheme + r + "/cursor/60", Scheme + r + "/ebpf/0", Scheme + r + "/file/session.gif", Scheme + r + "/file/frames/notes.txt"} {
		a, err := Parse(s)
		if err != nil || a.String() != s {
			t.Errorf("%s: %v, %s", s, err, a)
		}
	}
	for _, s := range []string{"vm://" + r, Scheme + r[:63], Scheme + "A" + r[1:], Scheme + r + "/gif/1", Scheme + r + "/vhs", Scheme + r + "/vhs/-1", Scheme + r + "/vhs/01", Scheme + r + "/vhs/1/2", Scheme + r + "/file/", Scheme + r + "/file/../x", Scheme + r + "/file/a//b"} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%s parsed", s)
		}
	}
}

// One audit path fits trees of several sizes: leaf 2 of 3 and leaf 1 of 2
// hash the same way. The size in the root is what tells them apart.
func TestSizeIsBound(t *testing.T) {
	leaves := leavesN(3)
	inc, err := Include(leaves, leaves[2].Name)
	if err != nil || inc.Verify() != nil {
		t.Fatal(err)
	}
	inc.Index, inc.Size = 1, 2
	if inc.Verify() == nil {
		t.Fatal("a proof for leaf 2 of 3 also verified as leaf 1 of 2")
	}
}

// A proof that claims an absurd size is refused at once. It used to send the
// size arithmetic into an endless loop.
func TestAbsurdSizes(t *testing.T) {
	leaves := leavesN(5)
	for _, size := range []int{0, -1, 1 << 41, 4611686018427387905} {
		inc, _ := Include(leaves, "app/1")
		inc.Size = size
		done := make(chan error, 1)
		go func() { done <- inc.Verify() }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("size %d verified", size)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("size %d: verify did not return", size)
		}
	}
	inc, _ := Include(leaves, "app/1")
	inc.Path = make([]string, 65)
	if inc.Verify() == nil {
		t.Error("a path of 65 steps verified")
	}
}
