package vmaddr

import "testing"

func TestParse(t *testing.T) {
	ok := []struct {
		in, canon, kind string
		want            Addr
	}{
		{"vm://local", "vm://local", "host", Addr{"local", "default", "", "", -1}},
		{"vm://colima/", "vm://colima", "host", Addr{"colima", "default", "", "", -1}},
		{"vm://default.colima", "vm://colima", "host", Addr{"colima", "default", "", "", -1}},
		{"vm://Build.Colima", "vm://build.colima", "host", Addr{"colima", "build", "", "", -1}},
		{"vm://lab.example.com.ssh/r1", "vm://lab.example.com.ssh/r1", "recording", Addr{"ssh", "lab.example.com", "r1", "", -1}},
		{"vm://guest.boxxy/20261211t2150-3f9a/ebpf", "vm://guest.boxxy/20261211t2150-3f9a/ebpf", "layer", Addr{"boxxy", "guest", "20261211t2150-3f9a", "ebpf", -1}},
		{"vm://colima/r1/app/0", "vm://colima/r1/app/0", "frame", Addr{"colima", "default", "r1", "app", 0}},
		{"vm://colima/r1/vhs/42/", "vm://colima/r1/vhs/42", "frame", Addr{"colima", "default", "r1", "vhs", 42}},
	}
	for _, c := range ok {
		a, err := Parse(c.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", c.in, err)
			continue
		}
		if a != c.want {
			t.Errorf("Parse(%q) = %+v, want %+v", c.in, a, c.want)
		}
		if a.String() != c.canon || a.Kind() != c.kind {
			t.Errorf("%q: String %q Kind %q, want %q %q", c.in, a.String(), a.Kind(), c.canon, c.kind)
		}
		if b, err := Parse(a.String()); err != nil || b != a {
			t.Errorf("%q does not round-trip: %+v %v", a.String(), b, err)
		}
	}
	bad := []string{
		"", "colima", "http://colima", "vm://", "vm:///r1", "vm://qemu", "vm://.colima", "vm://colima:22",
		"vm://me@colima", "vm://colima?x=1", "vm://colima/R1", "vm://colima/r1/kernel", "vm://colima/r1/app/-1",
		"vm://colima/r1/app/x", "vm://colima/r1/app/1/2",
	}
	for _, s := range bad {
		if a, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", s, a)
		}
	}
}

func TestBuild(t *testing.T) {
	h := Host("colima", "")
	if got := h.In("r1").Frame(EBPF, 7).String(); got != "vm://colima/r1/ebpf/7" {
		t.Errorf("got %q", got)
	}
	if got := Host("ssh", "box").In("r2").String(); got != "vm://box.ssh/r2" {
		t.Errorf("got %q", got)
	}
}

func TestInstanceIsAPlainName(t *testing.T) {
	for _, s := range []string{
		"vm://-oproxycommand.ssh",
		"vm://-h.docker",
		"vm://a..colima/x",
		"vm://.colima",
		"vm://a-.docker",
		"vm://a%20b.ssh",
		"vm://a$b.ssh",
		"vm://[::1].ssh",
	} {
		if a, err := Parse(s); err == nil && a.Instance != "a..colima" {
			if !instanceRE.MatchString(a.Instance) {
				t.Errorf("Parse(%q) accepted instance %q", s, a.Instance)
			}
		}
	}
	for _, s := range []string{"vm://-h.docker", "vm://a-.docker", "vm://.colima"} {
		if _, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) should fail", s)
		}
	}
	for _, s := range []string{"vm://lab.example.com.ssh", "vm://desktop-linux.docker", "vm://my_ctx.docker", "vm://build.colima"} {
		if _, err := Parse(s); err != nil {
			t.Errorf("Parse(%q): %v", s, err)
		}
	}
}
