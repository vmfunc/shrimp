package ui

import (
	"fmt"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/vmfunc/shrimp/internal/term"
	"github.com/vmfunc/shrimp/internal/vectors"
)

// Smallest terminal the layout is drawn in, and the width below which only
// the focused pane is shown.
const (
	minW, minH = 40, 10
	wideW      = 90
)

// layout splits the body (everything but the header and footer lines).
// With single true, the focused pane takes the whole body.
func (m *Model) layout() (single bool, leftW, rightW, testsH, detailH int) {
	bodyH := m.h - 2
	if m.w < wideW {
		return true, m.w, m.w, bodyH, bodyH
	}
	leftW = clamp(m.w/3, 30, 46)
	testsH = max(bodyH*2/5, 6)
	return false, leftW, m.w - leftW, testsH, bodyH - testsH
}

// View draws the screen.
func (m *Model) View() tea.View {
	content := m.render()
	m.tracer.record(m, content)
	v := tea.NewView(content)
	v.AltScreen = true
	v.WindowTitle = "shrimp"
	return v
}

func (m *Model) render() string {
	if m.w < minW || m.h < minH {
		return fmt.Sprintf("terminal too small: %d×%d, need %d×%d", m.w, m.h, minW, minH)
	}
	bodyH := m.h - 2
	var body []string
	switch {
	case m.indexing || (m.splash > 0 && m.err == nil):
		line := "  indexing vector files in " + m.dir + " …"
		if !m.indexing {
			line = fmt.Sprintf("  %s files · %s tests in %s", comma(len(m.files)), comma(m.totalTests), m.dir)
		}
		body = box("shrimp", withTank([]string{"", line}, m.w-2, bodyH-2, m.frame), m.w, bodyH, true)
	case m.err != nil:
		body = box("error", append([]string{""}, indentAll(wrap(m.err.Error(), m.w-6))...), m.w, bodyH, true)
	case m.mode == modeHelp:
		body = box("keys", withTank(helpLines(), m.w-2, bodyH-2, m.frame), m.w, bodyH, true)
	case m.mode == modeFlags:
		body = m.flagsBox(m.w, bodyH)
	default:
		single, leftW, rightW, testsH, detailH := m.layout()
		if single {
			switch m.focus {
			case paneFiles:
				body = m.filesBox(m.w, bodyH)
			case paneTests:
				body = m.testsBox(m.w, bodyH)
			default:
				body = m.detailBox(m.w, bodyH)
			}
		} else {
			right := append(m.testsBox(rightW, testsH), m.detailBox(rightW, detailH)...)
			body = beside(m.filesBox(leftW, bodyH), right)
		}
	}
	// Vector files can hold any bytes. Whatever they put on the screen, only
	// colour and style reach the terminal as control sequences.
	return term.Screen(m.header() + "\n" + strings.Join(body, "\n") + "\n" + m.footer())
}

func indentAll(lines []string) []string {
	for i := range lines {
		lines[i] = "  " + lines[i]
	}
	return lines
}

func (m *Model) header() string {
	left := sBadge.Render(" shrimp ")
	if !m.indexing && m.err == nil {
		left += fmt.Sprintf(" %s files · %s tests  ", comma(len(m.files)), comma(m.totalTests))
		left += sValid.Render("✓ "+comma(m.totals[vectors.Valid])) + "  " +
			sInvalid.Render("✗ "+comma(m.totals[vectors.Invalid])) + "  " +
			sAccept.Render("~ "+comma(m.totals[vectors.Acceptable]))
	}
	room := m.w - ansi.StringWidth(left) - 2
	if room < 12 {
		return fit(left, m.w)
	}
	dir := fitLeft(m.dir, room)
	return left + strings.Repeat(" ", m.w-ansi.StringWidth(left)-ansi.StringWidth(dir)) + sDim.Render(dir)
}

func (m *Model) footer() string {
	if m.mode == modeFilter {
		what := "tests"
		if m.focus == paneFiles {
			what = "files"
		}
		return fit(sAccent.Render("filter "+what+" /")+m.input+"█"+sDim.Render("  enter keep · esc clear"), m.w)
	}
	if m.status != "" {
		return fit(" "+m.glint()+" "+sAccent.Render(m.status), m.w)
	}
	hint := " ? help · tab pane · / filter · v i a results · f flag · y copy · q quit"
	switch m.mode {
	case modeFlags:
		hint = " enter choose · esc cancel"
	case modeHelp:
		hint = " any key to close"
	}
	return sDim.Render(fit(hint, m.w))
}

// window returns the slice [off, off+n) of a list of total rows that keeps
// cur visible, and the adjusted offset.
func window(cur, off, n, total int) (int, int) {
	if cur < off {
		off = cur
	}
	if cur >= off+n {
		off = cur - n + 1
	}
	off = clamp(off, 0, max(total-n, 0))
	return off, min(off+n, total)
}

func selStyle(focused bool, s string) string {
	if focused {
		return sSel.Render(s)
	}
	return sSelDim.Render(s)
}

func (m *Model) filesBox(w, h int) []string {
	inner, rows := w-2, h-2
	title := fmt.Sprintf("files %d", len(m.fileView))
	if m.fileQuery != "" {
		title = fmt.Sprintf("files %d/%d · /%s", len(m.fileView), len(m.files), m.fileQuery)
	}
	focused := m.focus == paneFiles
	var lines []string
	if len(m.fileView) == 0 {
		lines = []string{"", sDim.Render("  no file matches"), sDim.Render("  esc clears the filter")}
	}
	var end int
	m.fileOff, end = window(m.fileCur, m.fileOff, rows, len(m.fileView))
	for i := m.fileOff; i < end; i++ {
		info := &m.files[m.fileView[i]]
		count := comma(info.Tests)
		if info.Err != nil {
			count = "unreadable"
		}
		name := fit(" "+info.Name, inner-len(count)-2)
		switch {
		case i == m.fileCur:
			lines = append(lines, selStyle(focused, name+" "+count+" "))
		case info.Err != nil:
			lines = append(lines, sInvalid.Render(name+" "+count))
		default:
			lines = append(lines, name+" "+sDim.Render(count))
		}
	}
	return m.paneBox(title, lines, w, h, focused)
}

// filterSummary names the test filters in force.
func (m *Model) filterSummary() string {
	var parts []string
	if m.filter.Query != "" {
		parts = append(parts, "/"+m.filter.Query)
	}
	if m.filter.Flag != "" {
		parts = append(parts, "flag "+m.filter.Flag)
	}
	for _, r := range []string{vectors.Valid, vectors.Invalid, vectors.Acceptable} {
		if m.filter.Hide[r] {
			parts = append(parts, "no "+r)
		}
	}
	return strings.Join(parts, " · ")
}

func (m *Model) testsBox(w, h int) []string {
	inner, rows := w-2, h-2
	focused := m.focus == paneTests
	info := m.selectedInfo()
	switch {
	case info == nil:
		return m.paneBox("tests", []string{"", sDim.Render("  no file selected")}, w, h, focused)
	case m.curErr != nil:
		lines := append([]string{"", sErr.Render("  cannot read " + info.Name)}, indentAll(wrap(m.curErr.Error(), inner-4))...)
		return m.paneBox(info.Name, lines, w, h, focused)
	case m.cur == nil:
		return m.paneBox(info.Name, []string{"", sDim.Render("  loading…")}, w, h, focused)
	}
	f := m.cur
	title := f.Info.Name
	if f.Info.Algorithm != "" {
		title += " · " + f.Info.Algorithm
	}
	title += fmt.Sprintf(" · %d", len(m.testView))
	if m.filter.Active() {
		title += fmt.Sprintf("/%d · %s", len(f.Tests), m.filterSummary())
	} else {
		title += " tests"
	}
	if len(m.testView) == 0 {
		msg := "  this file has no tests"
		if m.filter.Active() {
			msg = "  no test matches · esc clears the filters"
		}
		return m.paneBox(title, []string{"", sDim.Render(msg)}, w, h, focused)
	}
	idW := 3 // the widest tcId in the file, so the column does not shift
	for _, t := range f.Tests {
		idW = max(idW, len(strconv.Itoa(t.TcID)))
	}
	var lines []string
	var end int
	m.testOff, end = window(m.testCur, m.testOff, rows, len(m.testView))
	for i := m.testOff; i < end; i++ {
		t := f.Tests[m.testView[i]]
		flags := strings.Join(t.Flags, ",")
		flagW := min(ansi.StringWidth(flags), inner/3)
		commentW := inner - idW - 5 - flagW - 1
		comment := t.Comment
		if comment == "" {
			comment = "(no comment)"
		}
		id := fmt.Sprintf(" %*d ", idW, t.TcID)
		if i == m.testCur {
			lines = append(lines, selStyle(focused, id+glyph(t.Result)+" "+fit(comment, commentW)+" "+fit(flags, flagW)+" "))
			continue
		}
		if t.Comment == "" {
			comment = sDim.Render(fit(comment, commentW))
		}
		lines = append(lines, sDim.Render(id)+resultStyle(t.Result).Render(glyph(t.Result))+" "+fit(comment, commentW)+" "+sDim.Render(fit(flags, flagW)))
	}
	return m.paneBox(title, lines, w, h, focused)
}

func (m *Model) detailBox(w, h int) []string {
	inner, rows := w-4, h-2
	focused := m.focus == paneDetail
	t := m.selectedTest()
	if t == nil {
		return m.paneBox("detail", nil, w, h, focused)
	}
	if m.detailFor != t || m.detailW != inner {
		m.detailFor, m.detailW = t, inner
		m.detail = detailLines(m.cur, t, inner)
	}
	m.detailOff = clamp(m.detailOff, 0, max(len(m.detail)-rows, 0))
	end := min(m.detailOff+rows, len(m.detail))
	title := fmt.Sprintf("tcId %d", t.TcID)
	if len(m.detail) > rows {
		title += fmt.Sprintf(" · lines %d–%d of %d", m.detailOff+1, end, len(m.detail))
	}
	lines := make([]string, 0, rows)
	for _, l := range m.detail[m.detailOff:end] {
		lines = append(lines, " "+l)
	}
	return m.paneBox(title, lines, w, h, focused)
}

func (m *Model) flagsBox(w, h int) []string {
	inner, rows := w-2, h-2
	f := m.cur
	noteRows := min(rows/3, 8)
	listRows := rows - noteRows - 1
	off, end := window(m.flagAt, 0, listRows, len(m.flags))
	nameW := 12
	for _, flag := range m.flags {
		nameW = max(nameW, ansi.StringWidth(flag))
	}
	nameW = min(nameW, inner/2)
	var lines []string
	for i := off; i < end; i++ {
		flag := m.flags[i]
		name, count, bug := flag, f.FlagCount[flag], f.Info.Notes[flag].BugType
		if flag == "" {
			name, count, bug = "(all tests)", len(f.Tests), ""
		}
		row := fmt.Sprintf(" %s %6s  %s", fit(name, nameW), comma(count), bug)
		if i == m.flagAt {
			lines = append(lines, sSel.Render(fit(row, inner)))
		} else {
			lines = append(lines, fmt.Sprintf(" %s %s  %s", fit(name, nameW), sDim.Render(fmt.Sprintf("%6s", comma(count))), sAccept.Render(bug)))
		}
	}
	for len(lines) < listRows {
		lines = append(lines, "")
	}
	lines = append(lines, sDim.Render(strings.Repeat("─", inner)))
	if flag := m.flags[m.flagAt]; flag != "" {
		n, ok := f.Info.Notes[flag]
		note := noteLines(flag, n, ok, inner-2)
		lines = append(lines, note[:min(len(note), noteRows)]...)
	} else {
		lines = append(lines, sDim.Render("  show every test of "+f.Info.Name))
	}
	return box(fmt.Sprintf("flags in %s · %d", f.Info.Name, len(m.flags)-1), lines, w, h, true)
}

func helpLines() []string {
	rows := [][2]string{
		{"tab  shift+tab", "next / previous pane"},
		{"h l  ← →  enter", "move between files, tests and detail"},
		{"j k  ↓ ↑", "move the cursor, or scroll the detail"},
		{"ctrl+d  ctrl+u", "half a page down / up"},
		{"space  pgdn  pgup", "a page down / up"},
		{"g  G", "first / last"},
		{"", ""},
		{"/", "filter the focused list as you type"},
		{"", "files: name, algorithm, schema, group type, flag, bug type, CVE"},
		{"", "tests: tcId, comment, result, flag, or any field value (hex too)"},
		{"v  i  a", "hide or show valid / invalid / acceptable tests"},
		{"f", "show only tests with one flag; lists every flag and its note"},
		{"esc", "clear the filters of the focused list"},
		{"", ""},
		{"y", "copy the selected test as JSON"},
		{"Y", "copy the path of the selected file"},
		{"?", "this help"},
		{"q  ctrl+c", "quit"},
	}
	lines := []string{""}
	for _, r := range rows {
		lines = append(lines, "  "+sKey.Render(fit(r[0], 20))+r[1])
	}
	lines = append(lines, "", "  "+sValid.Render("✓ valid")+"  "+sInvalid.Render("✗ invalid")+"  "+sAccept.Render("~ acceptable")+sDim.Render("  the result a correct implementation must give"))
	return lines
}

// paneBox is box for one of the three panes: the focused one's title
// shimmers for a moment after it gets the focus.
func (m *Model) paneBox(title string, body []string, w, h int, focused bool) []string {
	if focused && m.shimmer > 0 {
		return boxGlow(title, body, w, h, m.shimmer)
	}
	return box(title, body, w, h, focused)
}
