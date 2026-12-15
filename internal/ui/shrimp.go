package ui

import (
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// Motion: a tank with a swimming shrimp on the help screen and at startup, a
// sweep of colour over a pane's title when it gets the focus, and a glint on
// status messages.
//
// The rules that keep it from being a nuisance:
//   - Nothing ticks unless something on screen is moving. An idle shrimp
//     costs no wakeups.
//   - Every picture is a function of the size and the frame number alone, so
//     it survives any resize and draws the same way every time.
//   - A key never waits for an animation: it ends the startup tank and is
//     then handled as usual.
//   - SHRIMP_MOTION=off turns it all off.

const (
	motionTick    = 80 * time.Millisecond
	splashFrames  = 9 // the startup tank stays about this long, unless a key comes first
	shimmerFrames = 7
	toastFrames   = 10
)

type motionTickMsg struct{}

// MotionFromEnv reports whether the environment allows motion.
func MotionFromEnv() bool {
	switch strings.ToLower(os.Getenv("SHRIMP_MOTION")) {
	case "off", "0", "false", "no", "none":
		return false
	}
	return true
}

// SetMotion turns animation on or off. Call it before the program starts.
func (m *Model) SetMotion(on bool) *Model {
	m.motion = on
	m.splash = 0
	if on {
		m.splash = splashFrames
	}
	return m
}

// moving reports whether anything on screen is in motion right now.
func (m *Model) moving() bool {
	return m.motion && (m.indexing || m.splash > 0 || m.mode == modeHelp || m.shimmer > 0 || m.toast > 0)
}

// animate starts the tick chain, unless one is running or nothing moves.
func (m *Model) animate() tea.Cmd {
	if m.ticking || !m.moving() {
		return nil
	}
	m.ticking = true
	return tea.Tick(motionTick, func(time.Time) tea.Msg { return motionTickMsg{} })
}

// tick advances every animation by one frame.
func (m *Model) tick() tea.Cmd {
	m.ticking = false
	if !m.moving() {
		return nil
	}
	m.frame++
	for _, n := range []*int{&m.splash, &m.shimmer, &m.toast} {
		if *n > 0 {
			*n--
		}
	}
	return m.animate()
}

// The shrimp, facing left, in two poses: legs forward and legs back.
var shrimpPoses = [2][]string{
	pad(
		`  \   \         __..---..__`,
		`   \   \    _.-'  |  |  |  '-._`,
		`    \   \.-' o    |  |  |  \   '.`,
		`  ====<__    _  __|__|__|   \    \`,
		`     /  /'-./|./|./|./  '.   |   |`,
		`    /  /    ' ' ' '       \  /  /`,
		`   /                   _.-'.'  /`,
		`                     <{{{_.-'`,
	),
	pad(
		` \    \         __..---..__`,
		`  \    \    _.-'  |  |  |  '-._`,
		`   \_   \.-' o    |  |  |  \   '.`,
		`  ====<__    _  __|__|__|   \    \`,
		`    _/  /'-.\|.\|.\|.\  '.   |   |`,
		`   /   /     ' ' ' '      \  /  /`,
		`  /                    _.-'.'  /`,
		`                    <{{{{_.-'`,
	),
}

// shrimpW and shrimpH are the size of the shrimp.
var shrimpW, shrimpH = len(shrimpPoses[0][0]), len(shrimpPoses[0])

// pad makes every row as wide as the widest of all poses: 34 cells.
func pad(rows ...string) []string {
	const w = 34
	for i, r := range rows {
		if len(r) > w {
			panic(fmt.Sprintf("shrimp row %d is wider than %d", i, w))
		}
		rows[i] = r + strings.Repeat(" ", w-len(r))
	}
	return rows
}

// mirror turns a row to face the other way.
func mirror(row string) string {
	swap := map[byte]byte{'/': '\\', '\\': '/', '<': '>', '>': '<', '{': '}', '}': '{', '(': ')', ')': '('}
	out := make([]byte, len(row))
	for i := 0; i < len(row); i++ {
		c := row[len(row)-1-i]
		if s, ok := swap[c]; ok {
			c = s
		}
		out[i] = c
	}
	return string(out)
}

// hsl converts a colour to "#rrggbb". h is in degrees; s and l are 0 to 1.
func hsl(h, s, l float64) string {
	h = math.Mod(h, 360)
	if h < 0 {
		h += 360
	}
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

// A canvas is a grid of coloured characters.
type canvas struct {
	w, h  int
	runes []rune
	color []string // a lipgloss colour for each cell; "" leaves the cell blank
}

func newCanvas(w, h int) *canvas {
	w, h = max(w, 0), max(h, 0)
	return &canvas{w: w, h: h, runes: make([]rune, w*h), color: make([]string, w*h)}
}

// set draws one character. Off the canvas, it does nothing.
func (c *canvas) set(x, y int, r rune, color string) {
	if x < 0 || y < 0 || x >= c.w || y >= c.h || r == ' ' {
		return
	}
	c.runes[y*c.w+x], c.color[y*c.w+x] = r, color
}

// lines renders the canvas: h lines of exactly w cells.
func (c *canvas) lines() []string {
	styles := map[string]lipgloss.Style{}
	out := make([]string, c.h)
	for y := range out {
		var b strings.Builder
		for x := 0; x < c.w; x++ {
			col := c.color[y*c.w+x]
			if col == "" {
				b.WriteByte(' ')
				continue
			}
			st, ok := styles[col]
			if !ok {
				st = lipgloss.NewStyle().Foreground(lipgloss.Color(col))
				if strings.HasPrefix(col, "#") {
					st = st.Bold(true)
				}
				styles[col] = st
			}
			b.WriteString(st.Render(string(c.runes[y*c.w+x])))
		}
		out[y] = b.String()
	}
	return out
}

// mix is a cheap hash, for scattering things without a random source.
func mix(n int) int {
	x := uint32(n)*2654435761 + 0x9e3779b9
	x ^= x >> 15
	x *= 2246822519
	x ^= x >> 13
	return int(x & 0x7fffffff)
}

// tank draws frame number frame of a w by h tank: sand, weed, fish, bubbles
// and the shrimp, which swims from wall to wall. It draws what fits.
func tank(w, h, frame int) *canvas {
	c := newCanvas(w, h)
	if w < 4 || h < 2 {
		return c
	}
	// Sand.
	for x := 0; x < w; x++ {
		switch mix(x) % 5 {
		case 0:
			c.set(x, h-1, '.', "8")
		case 1:
			c.set(x, h-1, '_', "8")
		case 2:
			c.set(x, h-1, ',', "8")
		}
	}
	// Weed, swaying.
	for i, n := 0, max(1, w/18); i < n; i++ {
		x := i*w/n + mix(i+100)%max(w/n-1, 1) // one stalk somewhere in each stretch of the floor
		tall := min(2+mix(i+200)%3, h-2)
		for k := 0; k < tall; k++ {
			lean := (frame/5 + k + i) % 2
			ch := '('
			if lean == 1 {
				ch = ')'
			}
			c.set(x+lean, h-2-k, ch, hsl(float64(110+12*k), 0.65, 0.42+0.05*float64(k)))
		}
	}
	// Small fish, high in the water, each at its own pace.
	if h >= 6 {
		for i := 0; i < min(w/28, 3, h/3); i++ {
			y := 1 + i // a row each, so two never run into one another
			at := (frame*(i+2)/2 + mix(i+400)%w) % (w + 8)
			body, x := "><>", at-4
			if i%2 == 1 {
				body, x = "<><", w+3-at
			}
			for j, r := range body {
				c.set(x+j, y, r, hsl(float64(25+140*i), 0.8, 0.62))
			}
		}
	}
	// Bubbles, rising and wobbling.
	for i := 0; i < max(2, w/11); i++ {
		rise := (frame*(1+mix(i+500)%2)/2 + mix(i+600)) % (h + 5)
		y := h - 2 - rise
		x := mix(i+700)%w + [4]int{0, 1, 0, -1}[(frame/3+i)%4]
		ch := 'o'
		switch {
		case rise > 2*h/3:
			ch = '.'
		case rise > h/3:
			ch = '°'
		}
		c.set(x, y, ch, hsl(190, 0.7, 0.55+0.25*float64(rise)/float64(h+5)))
	}
	// The shrimp.
	if w >= shrimpW && h >= shrimpH {
		span := w - shrimpW
		x, facingRight := 0, false
		if span > 0 {
			t := frame % (2 * span)
			x, facingRight = t, true // out along the tank, head first
			if t >= span {
				x, facingRight = 2*span-t, false // and back
			}
		}
		y := (h-shrimpH)/2 + int(math.Round(math.Sin(float64(frame)/5)))
		y = max(0, min(y, h-1-shrimpH))
		if h == shrimpH {
			y = 0
		}
		for row, s := range shrimpPoses[(frame/3)%2] {
			if facingRight {
				s = mirror(s)
			}
			for col, r := range s {
				hue := float64(col*7 + row*11 - frame*9)
				glow := 0.68 + 0.10*math.Sin(float64(frame)/5-float64(col)/6)
				c.set(x+col, y+row, r, hsl(hue, 1, glow))
			}
		}
	}
	return c
}

// withTank adds a tank to a box body of w by h cells: under the lines when
// there is room for the shrimp there, else beside them, else not at all.
func withTank(lines []string, w, h, frame int) []string {
	widest := 0
	for _, l := range lines {
		widest = max(widest, ansi.StringWidth(l))
	}
	switch under, beside := h-len(lines)-1, w-widest-2; {
	case under >= shrimpH+2 && w >= shrimpW:
		return append(append(append([]string{}, lines...), ""), tank(w, under, frame).lines()...)
	case beside >= shrimpW && h >= shrimpH:
		t := tank(beside, h, frame).lines()
		out := make([]string, h)
		for i := range out {
			left := ""
			if i < len(lines) {
				left = lines[i]
			}
			out[i] = fit(left, w-beside) + t[i]
		}
		return out
	}
	return lines
}

// shimmer colours a title with a sweep that moves as phase counts down.
func shimmer(title string, phase int) string {
	var b strings.Builder
	for i, r := range []rune(title) {
		st := lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(hsl(float64(i*22+phase*50), 0.9, 0.7)))
		b.WriteString(st.Render(string(r)))
	}
	return b.String()
}

// glint is the mark before a status message; it flashes while the message is new.
func (m *Model) glint() string {
	if m.toast == 0 {
		return sAccent.Render("✦")
	}
	return lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(hsl(float64(m.toast*36), 1, 0.72))).Render("✦")
}
