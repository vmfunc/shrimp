package ui

import (
	"fmt"
	"math"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// The shrimp on the help and indexing screens. It is drawn only there, so
// the animation costs nothing while browsing.
var shrimpArt = pad(
	`  \   \         __..---..__`,
	`   \   \    _.-'  |  |  |  '-._`,
	`    \   \.-' o    |  |  |  \   '.`,
	`  ====<__    _  __|__|__|   \    \`,
	`     /  /'-./|./|./|./  '.   |   |`,
	`    /  /    ' ' ' '       \  /  /`,
	`   /                   _.-'.'  /`,
	`                     <{{{_.-'`,
)

// shrimpW is the width of the art, with a cell of margin on the right.
var shrimpW = len(shrimpArt[0])

const shrimpTick = 80 * time.Millisecond

// pad makes every row as wide as the widest, plus one.
func pad(rows ...string) []string {
	w := 0
	for _, r := range rows {
		w = max(w, len(r))
	}
	for i, r := range rows {
		rows[i] = r + strings.Repeat(" ", w+1-len(r))
	}
	return rows
}

type shrimpTickMsg struct{}

func shrimpNext() tea.Cmd {
	return tea.Tick(shrimpTick, func(time.Time) tea.Msg { return shrimpTickMsg{} })
}

// animated reports whether the shrimp is on screen.
func (m *Model) animated() bool {
	return m.indexing || m.mode == modeHelp
}

// animate starts the tick chain unless one is already running.
func (m *Model) animate() tea.Cmd {
	if m.ticking {
		return nil
	}
	m.ticking = true
	return shrimpNext()
}

// shrimp returns the art at one frame: a rainbow that travels along the
// body, under a slow pulse of brightness.
func shrimp(frame int) []string {
	out := make([]string, len(shrimpArt))
	for y, row := range shrimpArt {
		var b strings.Builder
		for x, r := range row {
			if r == ' ' {
				b.WriteByte(' ')
				continue
			}
			hue := math.Mod(float64(x*7+y*11-frame*9), 360)
			if hue < 0 {
				hue += 360
			}
			glow := 0.68 + 0.10*math.Sin(float64(frame)/5-float64(x)/6)
			b.WriteString(lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(hsl(hue, 1, glow))).Render(string(r)))
		}
		out[y] = b.String()
	}
	return out
}

// hsl converts a colour to "#rrggbb". h is in degrees; s and l are 0 to 1.
func hsl(h, s, l float64) string {
	c := (1 - math.Abs(2*l-1)) * s
	x := c * (1 - math.Abs(math.Mod(h/60, 2)-1))
	var r, g, b float64
	switch int(h / 60) {
	case 0:
		r, g = c, x
	case 1:
		r, g = x, c
	case 2:
		g, b = c, x
	case 3:
		g, b = x, c
	case 4:
		r, b = x, c
	default:
		r, b = c, x
	}
	m := l - c/2
	return fmt.Sprintf("#%02x%02x%02x", int((r+m)*255+.5), int((g+m)*255+.5), int((b+m)*255+.5))
}

// withShrimp adds the shrimp to a box body of w by h cells: beside the
// lines when they leave room on the right, else under them, else not at all.
func withShrimp(lines []string, w, h, frame int) []string {
	widest := 0
	for _, l := range lines {
		widest = max(widest, lipgloss.Width(l))
	}
	art := shrimp(frame)
	switch {
	case w >= widest+shrimpW+2 && h >= len(art)+1:
		out := make([]string, max(len(lines), len(art)+1))
		for i := range out {
			if i < len(lines) {
				out[i] = lines[i]
			}
			if j := i - 1; j >= 0 && j < len(art) {
				out[i] = fit(out[i], w-shrimpW) + art[j]
			}
		}
		return out
	case w >= shrimpW && h >= len(lines)+1+len(art):
		return append(append(lines, ""), art...)
	}
	return lines
}
