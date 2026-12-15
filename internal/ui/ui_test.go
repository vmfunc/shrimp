package ui

import (
	"os"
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
	case shrimpTickMsg: // the animation re-arms itself; tests send ticks by hand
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

func TestShrimp(t *testing.T) {
	a := start(t, fixtures, 140, 34)
	a.keys("?")
	a.want("<{{{___.'", "===(o)~~", "this help")
	a.checkGeometry()
	before := a.m.render()
	if _, cmd := a.m.Update(shrimpTickMsg{}); cmd == nil {
		t.Fatal("the shrimp stopped while the help was open")
	}
	after := a.m.render()
	if before == after || ansi.Strip(before) != ansi.Strip(after) {
		t.Fatal("a tick must change the shrimp's colours and nothing else")
	}

	// Under the keys when there is no room beside them, and gone when there is none at all.
	a = start(t, fixtures, 90, 40)
	a.keys("?")
	a.want("<{{{___.'")
	a.checkGeometry()
	a = start(t, fixtures, 60, 20)
	a.keys("?")
	a.wantNot("<{{{___.'")

	// Closing the help ends the animation.
	a.keys("x")
	if _, cmd := a.m.Update(shrimpTickMsg{}); cmd != nil {
		t.Fatal("the shrimp keeps ticking after the help closed")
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

	// Copying with nothing selected says so.
	a.keys("/").typ("zzzz").keys("enter y")
	a.want("no test selected to copy")
	a.keys("Y")
	a.want("no file selected to copy")
}
