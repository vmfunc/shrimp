package term

import (
	"strings"
	"testing"
)

func TestScreenKeepsOnlyStyle(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"plain", "héllo ✓\nworld", "héllo ✓\nworld"},
		{"sgr", "\x1b[1;38;2;1;2;3mbold\x1b[m", "\x1b[1;38;2;1;2;3mbold\x1b[m"},
		{"sgr with colons", "\x1b[38:5:9mx\x1b[0m", "\x1b[38:5:9mx\x1b[0m"},
		{"clipboard", "a\x1b]52;c;aGVsbG8=\x07b", "ab"},
		{"clipboard, ST", "a\x1b]52;c;aGVsbG8=\x1b\\b", "ab"},
		{"link", "\x1b]8;;http://evil.example\x1b\\text\x1b]8;;\x1b\\", "text"},
		{"cursor", "a\x1b[2J\x1b[Hb", "ab"},
		{"private mode", "a\x1b[?1049hb", "ab"},
		{"csi with intermediate", "a\x1b[0 qb", "ab"},
		{"sgr-like private", "a\x1b[>4;2mb", "ab"},
		{"reset", "a\x1bcb", "ab"},
		{"charset", "a\x1b(0b", "ab"},
		{"apc", "a\x1b_Gf=100;AAAA\x1b\\b", "ab"},
		{"dcs", "a\x1bP+q544e\x1b\\b", "ab"},
		{"c0", "a\rb\bc\ad\te\x00f", "abcdef"},
		{"del", "a\x7fb", "ab"},
		{"c1 as utf-8", "a\u009b2Jb\u009dx", "a2Jbx"},
		{"raw c1 byte", "a\x9bb", "a�b"},
		{"unterminated osc stops at the line", "a\x1b]0;title\nb", "a\nb"},
		{"unterminated osc at the end", "a\x1b]0;title", "a"},
		{"malformed csi", "a\x1b[\x01b", "ab"},
		{"lone esc at the end", "ab\x1b", "ab"},
	} {
		if got := Screen(c.in); got != c.want {
			t.Errorf("Screen %s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestPlainDropsStyleToo(t *testing.T) {
	if got := Plain("\x1b[31mred\x1b[m\n\x1b]52;c;eA==\x07ok\t."); got != "red\nok ." {
		t.Errorf("%q", got)
	}
}

// Whatever goes in, nothing but SGR and newlines comes out as a control.
func TestNothingElseSurvives(t *testing.T) {
	var all strings.Builder
	for i := 0; i < 256; i++ {
		for j := 0; j < 256; j += 7 {
			all.WriteByte(byte(i))
			all.WriteByte(byte(j))
			all.WriteString("x[]m;0")
		}
	}
	for _, out := range []string{Screen(all.String()), Plain(all.String())} {
		for i := 0; i < len(out); i++ {
			c := out[i]
			if c == 0x1b {
				end, sgr := escape(out, i)
				if !sgr {
					t.Fatalf("an escape that is not SGR survived: %q", out[i:min(end+4, len(out))])
				}
				i = end - 1
				continue
			}
			if (c < 0x20 && c != '\n') || c == 0x7f {
				t.Fatalf("control byte %#x survived", c)
			}
		}
		for _, r := range out {
			if r >= 0x80 && r <= 0x9f {
				t.Fatalf("C1 control %U survived", r)
			}
		}
	}
	if strings.Contains(Plain(all.String()), "\x1b") {
		t.Fatal("Plain kept an escape")
	}
}
