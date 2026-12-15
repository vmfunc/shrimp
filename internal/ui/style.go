package ui

import (
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/vmfunc/shrimp/internal/vectors"
)

// ANSI palette colours, so the app follows the terminal's theme.
var (
	sDim     = lipgloss.NewStyle().Foreground(lipgloss.Color("8"))
	sAccent  = lipgloss.NewStyle().Foreground(lipgloss.Color("12"))
	sHead    = lipgloss.NewStyle().Foreground(lipgloss.Color("12")).Bold(true)
	sKey     = lipgloss.NewStyle().Foreground(lipgloss.Color("6"))
	sValid   = lipgloss.NewStyle().Foreground(lipgloss.Color("2"))
	sInvalid = lipgloss.NewStyle().Foreground(lipgloss.Color("1"))
	sAccept  = lipgloss.NewStyle().Foreground(lipgloss.Color("3"))
	sErr     = lipgloss.NewStyle().Foreground(lipgloss.Color("1")).Bold(true)
	sBadge   = lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("12")).Bold(true)
	sSel     = lipgloss.NewStyle().Foreground(lipgloss.Color("0")).Background(lipgloss.Color("12")).Bold(true)
	sSelDim  = lipgloss.NewStyle().Foreground(lipgloss.Color("15")).Background(lipgloss.Color("8"))
	sBold    = lipgloss.NewStyle().Bold(true)
)

// glyph is the one-cell mark of a result.
func glyph(result string) string {
	switch result {
	case vectors.Valid:
		return "✓"
	case vectors.Invalid:
		return "✗"
	case vectors.Acceptable:
		return "~"
	}
	return "?"
}

func resultStyle(result string) lipgloss.Style {
	switch result {
	case vectors.Valid:
		return sValid
	case vectors.Invalid:
		return sInvalid
	case vectors.Acceptable:
		return sAccept
	}
	return sDim
}

// fit truncates or pads s to exactly w cells.
func fit(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if ansi.StringWidth(s) > w {
		s = ansi.Truncate(s, w, "…")
	}
	if pad := w - ansi.StringWidth(s); pad > 0 {
		s += strings.Repeat(" ", pad)
	}
	return s
}

// fitLeft keeps the end of s when it is too wide, as for a path.
func fitLeft(s string, w int) string {
	if n := ansi.StringWidth(s); n > w && w > 1 {
		return "…" + ansi.TruncateLeft(s, n-w+1, "")
	}
	return s
}

// box frames lines in a w by h border whose top edge carries a title.
func box(title string, body []string, w, h int, focused bool) []string {
	return boxTitled(title, body, w, h, focused, -1)
}

// boxGlow is a focused box whose title shimmers; phase picks the colours.
func boxGlow(title string, body []string, w, h, phase int) []string {
	return boxTitled(title, body, w, h, true, phase)
}

func boxTitled(title string, body []string, w, h int, focused bool, phase int) []string {
	border := sDim
	if focused {
		border = sAccent
	}
	inner := w - 2
	if inner < 1 || h < 2 {
		return make([]string, max(h, 0))
	}
	title = ansi.Truncate(title, max(inner-3, 0), "…")
	head, fill := border.Render("╭"), inner
	if title != "" {
		fill = inner - ansi.StringWidth(title) - 3
		switch {
		case phase >= 0:
			title = shimmer(title, phase)
		case focused:
			title = sHead.Render(title)
		}
		head = border.Render("╭─ ") + title + " "
	}
	out := make([]string, 0, h)
	out = append(out, head+border.Render(strings.Repeat("─", max(fill, 0))+"╮"))
	side := border.Render("│")
	for i := 0; i < h-2; i++ {
		line := ""
		if i < len(body) {
			line = body[i]
		}
		out = append(out, side+fit(line, inner)+side)
	}
	out = append(out, border.Render("╰"+strings.Repeat("─", inner)+"╯"))
	return out
}

// beside joins two blocks of lines left to right.
func beside(a, b []string) []string {
	out := make([]string, max(len(a), len(b)))
	for i := range out {
		if i < len(a) {
			out[i] = a[i]
		}
		if i < len(b) {
			out[i] += b[i]
		}
	}
	return out
}

// comma formats n with thousands separators.
func comma(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// isHex reports whether s looks like hex-encoded bytes, which is how
// Wycheproof writes keys, messages and signatures.
func isHex(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// hexASCII decodes s when every byte is printable ASCII.
func hexASCII(s string) (string, bool) {
	out := make([]byte, len(s)/2)
	for i := range out {
		b, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil || b < 0x20 || b > 0x7e {
			return "", false
		}
		out[i] = byte(b)
	}
	return string(out), true
}

// wrap breaks s into lines of at most w cells, on spaces where it can.
func wrap(s string, w int) []string {
	if w < 1 {
		w = 1
	}
	return strings.Split(ansi.Wrap(strings.TrimRight(s, "\n"), w, ""), "\n")
}
