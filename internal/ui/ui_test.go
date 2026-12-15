package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/vmfunc/shrimp/internal/vectors"
)

const fixtures = "../vectors/testdata/testvectors_v1"

// app is a model driven the way the runtime drives it, with commands run
// inline so loads finish before the next key.
type app struct {
	t *testing.T
	m *Model
}

func start(t *testing.T, dir string, w, h int) *app {
	t.Helper()
	a := &app{t, New(dir, nil)}
	a.send(tea.WindowSizeMsg{Width: w, Height: h})
	a.run(a.m.Init())
	return a
}

func (a *app) send(msg tea.Msg) {
	_, cmd := a.m.Update(msg)
	a.run(cmd)
}

func (a *app) run(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	switch msg := cmd().(type) {
	case tea.QuitMsg, nil:
	case motionTickMsg: // animations re-arm themselves; tests send ticks by hand
	case tea.BatchMsg:
		for _, c := range msg {
			a.run(c)
		}
	default:
		a.send(msg)
	}
}

// keys presses each space-separated key; a key of several letters that is
// not a named key is typed letter by letter.
func (a *app) keys(seq string) *app {
	for _, k := range strings.Fields(seq) {
		a.send(keyMsg(k))
	}
	return a
}

func (a *app) typ(text string) *app {
	for _, r := range text {
		a.send(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	return a
}

func keyMsg(k string) tea.KeyPressMsg {
	named := map[string]tea.KeyPressMsg{
		"enter": {Code: tea.KeyEnter}, "esc": {Code: tea.KeyEscape}, "tab": {Code: tea.KeyTab},
		"shift+tab": {Code: tea.KeyTab, Mod: tea.ModShift}, "backspace": {Code: tea.KeyBackspace},
		"up": {Code: tea.KeyUp}, "down": {Code: tea.KeyDown}, "left": {Code: tea.KeyLeft}, "right": {Code: tea.KeyRight},
		"pgdown": {Code: tea.KeyPgDown}, "pgup": {Code: tea.KeyPgUp}, "space": {Code: tea.KeySpace, Text: " "},
		"ctrl+d": {Code: 'd', Mod: tea.ModCtrl}, "ctrl+u": {Code: 'u', Mod: tea.ModCtrl}, "ctrl+w": {Code: 'w', Mod: tea.ModCtrl},
	}
	if m, ok := named[k]; ok {
		return m
	}
	r := []rune(k)[0]
	return tea.KeyPressMsg{Code: r, Text: k}
}

func (a *app) screen() string { return ansi.Strip(a.m.render()) }

func (a *app) want(subs ...string) {
	a.t.Helper()
	s := a.screen()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			a.t.Errorf("screen lacks %q:\n%s", sub, s)
		}
	}
}

func (a *app) wantNot(subs ...string) {
	a.t.Helper()
	s := a.screen()
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			a.t.Errorf("screen has %q:\n%s", sub, s)
		}
	}
}

// checkGeometry fails when the screen is not exactly w by h cells.
func (a *app) checkGeometry() {
	a.t.Helper()
	lines := strings.Split(a.m.render(), "\n")
	if len(lines) != a.m.h {
		a.t.Errorf("%d lines on a %d-row terminal", len(lines), a.m.h)
	}
	for i, l := range lines {
		if w := ansi.StringWidth(l); w > a.m.w {
			a.t.Errorf("line %d is %d cells on a %d-column terminal: %q", i, w, a.m.w, ansi.Strip(l))
		}
	}
}

func TestKeyNames(t *testing.T) {
	// The model switches on Key.String(); these are the names it expects.
	for name, want := range map[string]string{
		"enter": "enter", "esc": "esc", "tab": "tab", "shift+tab": "shift+tab", "space": "space",
		"ctrl+d": "ctrl+d", "pgdown": "pgdown", "backspace": "backspace", "G": "G", "/": "/", "?": "?",
	} {
		if got := keyMsg(name).String(); got != want {
			t.Errorf("%s reports as %q", name, got)
		}
	}
}

func TestBrowse(t *testing.T) {
	a := start(t, fixtures, 120, 30)
	a.checkGeometry()
	a.want("3 files · 5 tests", "✓ 2", "✗ 2", "~ 1", "broken", "unreadable", "ecdsa_demo", "hmac_demo", "cannot read broken")

	a.keys("j")
	a.want("ecdsa_demo · ECDSA · 4 tests", "pseudorandom signature", "tcId 1", "ValidSignature", "A valid signature.",
		"3 bytes", `"Msg"`, "publicKey.curve", "secp256r1")
	if a.m.focus != paneFiles {
		t.Fatalf("focus = %v", a.m.focus)
	}

	a.keys("enter j")
	if a.m.focus != paneTests || a.m.selectedTest().TcID != 2 {
		t.Fatalf("focus %v test %+v", a.m.focus, a.m.selectedTest())
	}
	a.want("tcId 2", "✗ invalid", "BER_ENCODING", "effect: May allow malleability.", "CVE-2020-14966")

	a.keys("G")
	a.want("tcId 4", "msg  empty", "sig  empty")
	a.keys("k")
	a.want("plain string note", "group 2/2", "sig  00  1 byte")
	a.wantNot("secp384r1") // below the fold of a 30-row terminal
	a.keys("tab G")
	a.want("secp384r1", "SHA-384", "Demo vectors for tests.")
	a.keys("g shift+tab")

	a.keys("j j j j j") // past the end stays on the last test
	if a.m.selectedTest().TcID != 4 {
		t.Errorf("cursor ran past the end: %d", a.m.selectedTest().TcID)
	}
	a.keys("tab")
	if a.m.focus != paneDetail {
		t.Errorf("tab from tests: focus = %v", a.m.focus)
	}
	a.keys("tab tab shift+tab")
	if a.m.focus != paneFiles {
		t.Errorf("focus cycle ended on %v", a.m.focus)
	}
	a.checkGeometry()
}

func TestFilters(t *testing.T) {
	a := start(t, fixtures, 120, 30)

	// Files, by CVE: only the ECDSA file's notes cite it.
	a.keys("/").typ("cve-2020")
	a.want("filter files /cve-2020", "files 1/3 · /cve-2020", "ecdsa_demo · ECDSA")
	a.wantNot("hmac_demo")
	a.keys("enter")
	if a.m.mode != modeNormal || a.m.fileQuery != "cve-2020" {
		t.Fatalf("enter should keep the filter: mode %v query %q", a.m.mode, a.m.fileQuery)
	}
	a.keys("/").typ("zzz")
	a.want("no file matches", "no file selected")
	a.checkGeometry()
	a.keys("esc")
	a.want("files 3")

	// Tests, by a hex fragment of a signature.
	a.keys("j l /").typ("deadbeef")
	a.want("1/4 · /deadbeef", "long form encoding")
	a.wantNot("pseudorandom signature")
	a.keys("backspace backspace backspace backspace").typ("f00d")
	a.want("no test matches")
	a.keys("ctrl+u enter")
	a.want("4 tests")

	// Results.
	a.keys("i")
	a.want("2/4 · no invalid", "hiding invalid tests")
	a.wantNot("long form encoding")
	a.keys("v a")
	a.want("0/4", "no test matches")
	a.keys("esc")
	a.want("4 tests", "test filters cleared")

	// Flag picker.
	a.keys("f")
	a.want("flags in ecdsa_demo · 3", "(all tests)", "ValidSignature", "BASIC", "BerEncodedSignature", "BER_ENCODING")
	a.checkGeometry()
	a.keys("j j")
	a.want("Signature uses alternative BER encoding.")
	a.keys("enter")
	a.want("1/4 · flag BerEncodedSignature", "tcId 2")
	if a.m.mode != modeNormal {
		t.Errorf("picker still open")
	}
	a.keys("f g enter")
	a.want("4 tests")

	// A filter belongs to its file: moving on drops it.
	a.keys("/").typ("edge").keys("enter h j")
	a.want("hmac_demo · HMACSHA256 · 1 tests", "(no comment)")
}

func TestCopyAndHelp(t *testing.T) {
	a := start(t, fixtures, 120, 30)
	a.keys("j l y")
	a.want("copied tcId 1 as JSON")
	a.keys("?")
	a.want("copy the selected test as JSON", "any key to close")
	a.checkGeometry()
	a.keys("x")
	a.want("ecdsa_demo · ECDSA")
}

func TestSizes(t *testing.T) {
	for _, sz := range [][2]int{{200, 60}, {120, 30}, {90, 24}, {89, 24}, {60, 20}, {40, 10}} {
		a := start(t, fixtures, sz[0], sz[1])
		for _, seq := range []string{"", "j", "l", "j", "l", "j j j", "f", "esc ?", "x h h /"} {
			a.keys(seq)
			a.checkGeometry()
		}
	}
	a := start(t, fixtures, 30, 8)
	a.want("terminal too small")

	// Narrow: one pane at a time, the focused one.
	a = start(t, fixtures, 70, 20)
	a.keys("j")
	a.want("files 3")
	a.wantNot("pseudorandom")
	a.keys("l")
	a.want("pseudorandom signature")
	a.wantNot("files 3")
	a.keys("l")
	a.want("publicKey.curve")
}

func TestErrors(t *testing.T) {
	a := start(t, t.TempDir(), 100, 24)
	a.want("error", "no .json vector files")
	a.checkGeometry()
}

func TestTrace(t *testing.T) {
	path := t.TempDir() + "/trace.jsonl"
	tr, err := NewTracer(path)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{t, New(fixtures, tr)}
	a.send(tea.WindowSizeMsg{Width: 120, Height: 30})
	a.run(a.m.Init())
	a.m.View()
	a.m.View() // an unchanged screen is not a new frame
	a.keys("j l j")
	a.m.View()
	tr.Close()
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d frames, want 2:\n%s", len(lines), b)
	}
	if !strings.Contains(lines[1], `"seq":1`) || !strings.Contains(lines[1], `"file":"ecdsa_demo"`) || !strings.Contains(lines[1], `"tc_id":2`) || !strings.Contains(lines[1], `"focus":"tests"`) {
		t.Errorf("frame 1 = %s", lines[1])
	}
}

// TestRealScreens prints screens over a real checkout, for eyeballing:
// WYCHEPROOF_DIR=... go test ./internal/ui -run RealScreens -v
func TestRealScreens(t *testing.T) {
	dir, ok := vectors.VectorDir(os.Getenv("WYCHEPROOF_DIR"))
	if !ok {
		t.Skip("WYCHEPROOF_DIR not set")
	}
	a := start(t, dir, 130, 34)
	a.checkGeometry()
	a.keys("/").typ("ecdsa secp256r1 sha256").keys("enter j j l j j j")
	a.checkGeometry()
	t.Log("\n" + a.screen())
	a.keys("f j j j")
	t.Log("\n" + a.screen())
	a.keys("enter l j j j j j j j j")
	a.checkGeometry()
	t.Log("\n" + a.screen())
	a.keys("esc h esc g")
	for range a.m.files { // every file and its first and last test stay in bounds
		a.keys("l G")
		a.checkGeometry()
		a.keys("g h j")
	}
}

// startMoving is start with animation on, and the startup tank still up.
func startMoving(t *testing.T, dir string, w, h int) *app {
	t.Helper()
	a := &app{t, New(dir, nil).SetMotion(true)}
	a.send(tea.WindowSizeMsg{Width: w, Height: h})
	a.run(a.m.Init())
	return a
}

// ticks sends n motion ticks and reports whether the chain is still alive.
func (a *app) ticks(n int) (alive bool) {
	for i := 0; i < n; i++ {
		_, cmd := a.m.Update(motionTickMsg{})
		alive = cmd != nil
	}
	return alive
}

func TestTankFitsAnySize(t *testing.T) {
	for _, sz := range [][2]int{{0, 0}, {-3, 5}, {1, 1}, {3, 9}, {34, 8}, {33, 8}, {34, 7}, {35, 9}, {60, 10}, {139, 13}, {200, 50}} {
		for frame := 0; frame < 400; frame += 7 {
			lines := tank(sz[0], sz[1], frame).lines()
			if len(lines) != max(sz[1], 0) {
				t.Fatalf("%v frame %d: %d lines", sz, frame, len(lines))
			}
			for _, l := range lines {
				if got := ansi.StringWidth(l); got != max(sz[0], 0) {
					t.Fatalf("%v frame %d: a line is %d cells wide", sz, frame, got)
				}
			}
		}
	}
	a, b := tank(120, 20, 77).lines(), tank(120, 20, 77).lines()
	if strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatal("the same frame drew two ways")
	}
}

func TestShrimpSwimsBothWays(t *testing.T) {
	const w, h = 80, 12
	left, right := "====<__", ">====" // the head, each way round; mirror keeps the underscores on the far side
	seen := map[string]bool{}
	for frame := 0; frame < 2*(w-shrimpW); frame++ {
		s := ansi.Strip(strings.Join(tank(w, h, frame).lines(), "\n"))
		switch {
		case strings.Contains(s, left):
			seen["left"] = true
		case strings.Contains(s, right):
			seen["right"] = true
		default:
			t.Fatalf("frame %d: no whole shrimp:\n%s", frame, s)
		}
	}
	if !seen["left"] || !seen["right"] {
		t.Fatalf("the shrimp swam only one way: %v", seen)
	}
	for _, pose := range shrimpPoses {
		for _, row := range pose {
			if len(row) != shrimpW || mirror(mirror(row)) != row {
				t.Fatalf("pose row %q is not %d wide or does not mirror back", row, shrimpW)
			}
		}
	}
}

func TestHelpTank(t *testing.T) {
	// Room under the keys: the tank spans the box.
	a := startMoving(t, fixtures, 140, 40)
	a.keys("?")
	a.want("====", "this help", "any key to close")
	a.checkGeometry()
	before := a.screen()
	if !a.ticks(1) {
		t.Fatal("the tank stopped while the help was open")
	}
	if a.screen() == before {
		t.Fatal("a tick did not move the tank")
	}
	a.checkGeometry()

	// Wide but short: beside the keys. Narrow and short: no tank, and the help is whole.
	a = startMoving(t, fixtures, 140, 26)
	a.keys("?")
	a.want("====", "this help")
	a.checkGeometry()
	a = startMoving(t, fixtures, 70, 26)
	a.keys("?")
	a.wantNot("====")
	a.want("this help")
	a.checkGeometry()

	// Closing the help lets the chain die.
	a.keys("x")
	if a.ticks(shimmerFrames + toastFrames + 2) {
		t.Fatal("something still ticks after the help closed")
	}
}

func TestStartupTank(t *testing.T) {
	a := startMoving(t, fixtures, 120, 30)
	a.want("3 files · 5 tests in", "====") // indexed, and the tank is still up
	a.wantNot("ecdsa_demo")
	a.checkGeometry()
	if a.ticks(splashFrames) {
		t.Fatal("the chain outlived the startup tank")
	}
	a.want("ecdsa_demo", "hmac_demo")
	if a.ticks(3) {
		t.Fatal("an idle screen ticks")
	}

	// A key ends the tank and still does its job.
	a = startMoving(t, fixtures, 120, 30)
	a.keys("j")
	a.want("ecdsa_demo · ECDSA · 4 tests")
	a.checkGeometry()
}

func TestFocusShimmerAndGlint(t *testing.T) {
	a := startMoving(t, fixtures, 120, 30)
	a.keys("j") // also ends the startup tank
	a.ticks(shimmerFrames + toastFrames)
	plain := a.m.render()

	_, cmd := a.m.Update(keyMsg("tab"))
	if cmd == nil || a.m.shimmer != shimmerFrames {
		t.Fatal("a focus change started no shimmer")
	}
	lit := a.m.render()
	if alive := a.ticks(shimmerFrames - 1); !alive {
		t.Fatal("the shimmer ended early")
	}
	if a.ticks(1) {
		t.Fatal("the shimmer never ends")
	}
	done := a.m.render()
	if ansi.Strip(lit) != ansi.Strip(done) || lit == done {
		t.Fatal("the shimmer must change colours and nothing else")
	}
	a.keys("shift+tab")
	a.ticks(shimmerFrames)
	if a.m.render() != plain {
		t.Fatal("the screen did not settle back to what it was")
	}

	a.keys("l y")
	a.want("✦ copied tcId 1 as JSON")
	if a.m.toast != toastFrames {
		t.Fatal("a status message started no glint")
	}
	a.ticks(toastFrames + shimmerFrames)
	if a.ticks(1) || a.m.ticking {
		t.Fatal("the glint never ends")
	}
	a.want("✦ copied tcId 1 as JSON")
}

func TestMotionOff(t *testing.T) {
	a := start(t, fixtures, 140, 40) // start leaves motion off
	a.want("ecdsa_demo")             // no startup tank
	for _, k := range []string{"?", "x", "tab", "j", "l", "y"} {
		if _, cmd := a.m.Update(keyMsg(k)); cmd != nil {
			if _, isTick := cmd().(motionTickMsg); isTick {
				t.Fatalf("%q started a tick with motion off", k)
			}
		}
	}
	a.keys("?")
	a.want(">====") // the shrimp is there, and still
	if a.ticks(2) {
		t.Fatal("a stray tick restarted the chain with motion off")
	}
	t.Setenv("SHRIMP_MOTION", "off")
	if MotionFromEnv() {
		t.Fatal("SHRIMP_MOTION=off is ignored")
	}
	t.Setenv("SHRIMP_MOTION", "")
	if !MotionFromEnv() {
		t.Fatal("motion should be on by default")
	}
}

// What the persona recordings turned up.
func TestPersonaFindings(t *testing.T) {
	// Esc and then "?", typed fast, arrive as alt+?: leave the filter, open the help.
	a := start(t, fixtures, 120, 30)
	a.keys("/").typ("ecdsa")
	a.send(tea.KeyPressMsg{Code: '?', Text: "?", Mod: tea.ModAlt})
	a.want("any key to close", "this help")
	a.keys("x")
	a.want("hmac_demo")
	a.wantNot("ecdsa?")

	// Alt+backspace is "delete a word", not esc and then backspace.
	a.keys("/").typ("ecdsa demo")
	a.send(tea.KeyPressMsg{Code: tea.KeyBackspace, Mod: tea.ModAlt})
	a.want("filter files /ecdsa █")
	a.keys("esc")

	// Copying with nothing selected says so.
	a.keys("/").typ("zzzz").keys("enter y")
	a.want("no test selected to copy")
	a.keys("Y")
	a.want("no file selected to copy")
}

// While something animates, the trace keeps new screens, focus changes and
// selection changes, and drops frames that only changed colour.
func TestTraceWithMotion(t *testing.T) {
	path := t.TempDir() + "/trace.jsonl"
	tr, err := NewTracer(path)
	if err != nil {
		t.Fatal(err)
	}
	a := &app{t, New(fixtures, tr).SetMotion(true)}
	a.send(tea.WindowSizeMsg{Width: 120, Height: 30})
	a.run(a.m.Init())
	a.keys("j") // ends the startup tank
	a.ticks(shimmerFrames + toastFrames)
	a.m.View()
	count := func() int {
		b, _ := os.ReadFile(path)
		return strings.Count(string(b), "\n")
	}
	base := count()

	a.keys("tab") // same text, new focus, and a shimmer starts
	a.m.View()
	if count() != base+1 {
		t.Fatalf("a focus change during a shimmer made %d frames, want 1", count()-base)
	}
	for i := 0; i < shimmerFrames; i++ {
		a.ticks(1)
		a.m.View()
	}
	if count() != base+1 {
		t.Fatalf("the shimmer's colours made %d extra frames", count()-base-1)
	}
	tr.Close()
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if !strings.Contains(lines[len(lines)-1], `"focus":"tests"`) {
		t.Errorf("last frame = %s", lines[len(lines)-1])
	}
}

// A vector file can hold any bytes. Whatever it holds, only colour and style
// reach the terminal as control sequences, and the layout holds.
func TestHostileVectorsCannotSteerTheTerminal(t *testing.T) {
	dir := t.TempDir()
	evil := "\x1b]52;c;cHduZWQ=\x07" + "\x1b[2J\x1b[H" + "\x1b]8;;http://evil.example\x1b\\click\x1b]8;;\x1b\\" + "\x1b_Gpayload\x1b\\" + "\u009b31m" + "\r\a\b"
	file := map[string]any{
		"algorithm": "EVIL" + evil, "schema": "x" + evil, "numberOfTests": 1, "header": []string{"h" + evil},
		"notes": map[string]any{"Flag" + evil: map[string]any{"bugType": "B" + evil, "description": "d" + evil, "effect": "e" + evil, "links": []string{"l" + evil}, "cves": []string{"c" + evil}}},
		"testGroups": []any{map[string]any{"type": "T" + evil, "key" + evil: "v" + evil, "tests": []any{
			map[string]any{"tcId": 1, "comment": "comment" + evil, "result": "valid", "flags": []string{"Flag" + evil}, "msg": "00" + evil},
		}}},
	}
	b, _ := json.Marshal(file)
	if err := os.WriteFile(filepath.Join(dir, "evil"+"\x1b[2J"+"_test.json"), b, 0o644); err != nil {
		t.Skip("this file system refuses the file name")
	}
	for _, size := range [][2]int{{140, 40}, {80, 24}} {
		a := start(t, dir, size[0], size[1])
		for _, seq := range []string{"", "l", "l", "j j j j j j j j", "h f", "esc ?", "x Y", "y"} {
			a.keys(seq)
			out := a.m.render()
			for i := 0; i < len(out); i++ {
				switch c := out[i]; {
				case c == 0x1b:
					j := i + 1
					if j >= len(out) || out[j] != '[' {
						t.Fatalf("after %q: an escape that is not CSI: %q", seq, out[i:min(i+12, len(out))])
					}
					for j++; j < len(out) && (out[j] >= '0' && out[j] <= '9' || out[j] == ';' || out[j] == ':'); j++ {
					}
					if j >= len(out) || out[j] != 'm' {
						t.Fatalf("after %q: a sequence that is not SGR: %q", seq, out[i:min(j+2, len(out))])
					}
					i = j
				case c < 0x20 && c != '\n', c == 0x7f:
					t.Fatalf("after %q: control byte %#x on the screen", seq, c)
				}
			}
			if strings.ContainsRune(out, '\u009b') {
				t.Fatalf("after %q: a C1 control on the screen", seq)
			}
			a.checkGeometry()
		}
		a.want("comment") // the text itself is still shown
	}
}
