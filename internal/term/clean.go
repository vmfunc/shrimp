// Package term keeps text that came from files out of the terminal's control
// channel. Vector files, recordings and exports can hold any bytes, escape
// sequences included, and a terminal acts on those: it can be told to set the
// clipboard, open links, or redraw the screen.
package term

import (
	"strings"
	"unicode/utf8"
)

// Screen cleans a screen the program has rendered. It keeps newlines and the
// colour and style sequences (SGR, "ESC [ … m") and drops every other escape
// sequence and control character.
func Screen(s string) string { return clean(s, true) }

// Plain cleans text for printing: it keeps newlines, turns tabs into spaces,
// and drops every escape sequence and every other control character.
func Plain(s string) string { return clean(s, false) }

func clean(s string, keepSGR bool) string {
	// Most strings need nothing: look before copying.
	dirty := false
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 0x20 && c != '\n') || c >= 0x7f {
			dirty = true
			break
		}
	}
	if !dirty {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\n':
			b.WriteByte(c)
			i++
		case c == '\t' && !keepSGR:
			b.WriteByte(' ')
			i++
		case c == 0x1b:
			end, sgr := escape(s, i)
			if sgr && keepSGR {
				b.WriteString(s[i:end])
			}
			i = end
		case c < 0x20 || c == 0x7f:
			i++
		case c < utf8.RuneSelf:
			b.WriteByte(c)
			i++
		default:
			r, size := utf8.DecodeRuneInString(s[i:])
			switch {
			case r == utf8.RuneError && size == 1:
				b.WriteRune(utf8.RuneError) // not UTF-8; some terminals read such bytes as controls
			case r >= 0x80 && r <= 0x9f: // the C1 controls
			default:
				b.WriteString(s[i : i+size])
			}
			i += size
		}
	}
	return b.String()
}

// escape measures the escape sequence that starts at s[i], an ESC. It
// returns where the sequence ends and whether it is a well-formed SGR.
func escape(s string, i int) (end int, sgr bool) {
	if i+1 >= len(s) {
		return len(s), false
	}
	switch s[i+1] {
	case '[': // CSI: parameters, intermediates, one final byte
		j := i + 2
		for j < len(s) && s[j] >= 0x30 && s[j] <= 0x3f {
			j++
		}
		params := j
		for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
			j++
		}
		if j < len(s) && s[j] >= 0x40 && s[j] <= 0x7e {
			return j + 1, s[j] == 'm' && j == params && plainSGR(s[i+2:params])
		}
		return i + 2, false // malformed: drop the introducer, keep what follows as text
	case ']', 'P', '^', '_', 'X': // OSC, DCS, PM, APC, SOS: a string, up to its terminator
		for j := i + 2; j < len(s); j++ {
			switch {
			case s[j] == 0x07:
				return j + 1, false
			case s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\':
				return j + 2, false
			case s[j] == '\n':
				return j, false // unterminated: it ends with the line
			}
		}
		return len(s), false
	}
	// Any other escape: intermediates, then one final byte.
	j := i + 1
	for j < len(s) && s[j] >= 0x20 && s[j] <= 0x2f {
		j++
	}
	if j < len(s) && s[j] >= 0x30 && s[j] <= 0x7e {
		j++
	}
	return j, false
}

// plainSGR reports whether CSI parameters are only digits, ';' and ':'.
func plainSGR(params string) bool {
	for i := 0; i < len(params); i++ {
		if c := params[i]; (c < '0' || c > '9') && c != ';' && c != ':' {
			return false
		}
	}
	return true
}
