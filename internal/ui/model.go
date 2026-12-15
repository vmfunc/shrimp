// Package ui is the terminal interface: a file list, the tests of the
// selected file, and the detail of the selected test.
package ui

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/vmfunc/shrimp/internal/vectors"
)

type pane int

const (
	paneFiles pane = iota
	paneTests
	paneDetail
)

func (p pane) String() string { return [...]string{"files", "tests", "detail"}[p] }

type mode int

const (
	modeNormal mode = iota
	modeFilter      // typing a filter for the focused list
	modeFlags       // choosing a flag to filter tests by
	modeHelp
)

// cacheSize is how many loaded files are kept, so moving back is instant.
const cacheSize = 8

// loadDelay lets the cursor run down the file list without parsing every
// file it passes.
const loadDelay = 40 * time.Millisecond

type (
	indexedMsg struct {
		infos []vectors.Info
		err   error
	}
	loadTickMsg struct{ seq int }
	loadedMsg   struct {
		path string
		file *vectors.File
		err  error
	}
)

// Model is the application state.
type Model struct {
	dir    string
	tracer *Tracer

	files      []vectors.Info
	fileView   []int // indexes into files that pass fileQuery
	fileCur    int   // position in fileView
	fileOff    int
	fileQuery  string
	totalTests int
	totals     map[string]int
	indexing   bool
	err        error

	cur     *vectors.File
	curErr  error
	loading string
	loadSeq int
	cache   map[string]*vectors.File
	order   []string

	filter   vectors.Filter
	testView []int // indexes into cur.Tests that pass filter
	testCur  int
	testOff  int

	detailOff int
	detailFor *vectors.Test
	detailW   int
	detail    []string

	focus  pane
	mode   mode
	input  string
	flags  []string // flag picker entries; "" is "all tests"
	flagAt int
	status string

	motion  bool // animations are on
	frame   int  // animation frame
	ticking bool // a motion tick is pending
	splash  int  // frames the startup tank still shows
	shimmer int  // frames the focused pane's title still shimmers
	toast   int  // frames the status message still glints

	w, h int
}

// New returns a model that browses the vector files in dir.
func New(dir string, tracer *Tracer) *Model {
	return &Model{
		dir:      dir,
		tracer:   tracer,
		indexing: true,
		cache:    map[string]*vectors.File{},
		filter:   vectors.Filter{Hide: map[string]bool{}},
		w:        80,
		h:        24,
	}
}

// Init starts indexing the vector files.
func (m *Model) Init() tea.Cmd {
	dir := m.dir
	return tea.Batch(m.animate(), func() tea.Msg {
		infos, err := vectors.Index(dir)
		return indexedMsg{infos, err}
	})
}

// Update handles one message.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case indexedMsg:
		m.indexing = false
		m.files, m.err = msg.infos, msg.err
		m.totalTests, m.totals = vectors.Totals(m.files)
		m.applyFileFilter()
		return m, m.selectFile()
	case motionTickMsg:
		return m, m.tick()
	case loadTickMsg:
		if msg.seq != m.loadSeq || m.loading == "" {
			return m, nil
		}
		path := m.loading
		return m, func() tea.Msg {
			f, err := vectors.Load(path)
			return loadedMsg{path, f, err}
		}
	case loadedMsg:
		if msg.err == nil {
			m.remember(msg.path, msg.file)
		}
		if msg.path == m.loading {
			m.loading = ""
			m.setFile(msg.file, msg.err)
		}
	case tea.PasteMsg:
		if m.mode == modeFilter {
			m.input += strings.ReplaceAll(msg.Content, "\n", " ")
			m.applyInput()
		}
	case tea.KeyPressMsg:
		m.splash = 0 // a key never waits for the startup tank
		focus := m.focus
		cmd := m.key(msg)
		if m.motion {
			if m.focus != focus {
				m.shimmer = shimmerFrames
			}
			if m.status != "" {
				m.toast = toastFrames
			}
			cmd = tea.Batch(cmd, m.animate())
		}
		return m, cmd
	}
	return m, nil
}

func (m *Model) remember(path string, f *vectors.File) {
	if _, ok := m.cache[path]; !ok {
		m.order = append(m.order, path)
		if len(m.order) > cacheSize {
			delete(m.cache, m.order[0])
			m.order = m.order[1:]
		}
	}
	m.cache[path] = f
}

// selectedInfo is the file under the cursor.
func (m *Model) selectedInfo() *vectors.Info {
	if m.fileCur < 0 || m.fileCur >= len(m.fileView) {
		return nil
	}
	return &m.files[m.fileView[m.fileCur]]
}

// selectedTest is the test under the cursor.
func (m *Model) selectedTest() *vectors.Test {
	if m.cur == nil || m.testCur < 0 || m.testCur >= len(m.testView) {
		return nil
	}
	return m.cur.Tests[m.testView[m.testCur]]
}

// selectFile shows the file under the cursor, loading it if needed.
func (m *Model) selectFile() tea.Cmd {
	info := m.selectedInfo()
	if info == nil {
		m.loading = ""
		m.setFile(nil, nil)
		return nil
	}
	if m.cur != nil && m.cur.Info.Path == info.Path {
		return nil
	}
	if info.Err != nil {
		m.loading = ""
		m.setFile(nil, info.Err)
		return nil
	}
	if f, ok := m.cache[info.Path]; ok {
		m.loading = ""
		m.setFile(f, nil)
		return nil
	}
	m.setFile(nil, nil)
	m.loading = info.Path
	m.loadSeq++
	seq := m.loadSeq
	return tea.Tick(loadDelay, func(time.Time) tea.Msg { return loadTickMsg{seq} })
}

func (m *Model) setFile(f *vectors.File, err error) {
	m.cur, m.curErr = f, err
	m.filter.Query, m.filter.Flag = "", "" // both are about one file's tests
	m.testCur, m.testOff = 0, 0
	m.applyTestFilter()
}

func (m *Model) applyFileFilter() {
	prev := ""
	if info := m.selectedInfo(); info != nil {
		prev = info.Path
	}
	m.fileView = m.fileView[:0]
	m.fileCur = 0
	for i := range m.files {
		if m.files[i].Match(m.fileQuery) {
			if m.files[i].Path == prev {
				m.fileCur = len(m.fileView)
			}
			m.fileView = append(m.fileView, i)
		}
	}
	m.fileOff = 0
}

func (m *Model) applyTestFilter() {
	var keep *vectors.Test
	if t := m.selectedTest(); t != nil {
		keep = t
	}
	m.testView = nil
	m.testCur, m.testOff, m.detailOff = 0, 0, 0
	if m.cur == nil {
		return
	}
	m.testView = m.cur.Filter(m.filter)
	for i, idx := range m.testView {
		if m.cur.Tests[idx] == keep {
			m.testCur = i
			break
		}
	}
}

// applyInput filters the focused list by what has been typed so far.
func (m *Model) applyInput() tea.Cmd {
	if m.focus == paneFiles {
		m.fileQuery = m.input
		m.applyFileFilter()
		return m.selectFile()
	}
	m.filter.Query = m.input
	m.applyTestFilter()
	return nil
}

func (m *Model) key(k tea.KeyPressMsg) tea.Cmd {
	s := k.String()
	if s == "ctrl+c" {
		return tea.Quit
	}
	m.status = ""
	switch m.mode {
	case modeFilter:
		return m.keyFilter(k)
	case modeFlags:
		return m.keyFlags(s)
	case modeHelp:
		m.mode = modeNormal
		if s == "q" {
			return tea.Quit
		}
		return nil
	}
	if m.indexing || m.err != nil {
		if s == "q" || s == "esc" {
			return tea.Quit
		}
		return nil
	}
	switch s {
	case "q":
		return tea.Quit
	case "?":
		m.mode = modeHelp
	case "tab":
		m.focus = (m.focus + 1) % 3
	case "shift+tab":
		m.focus = (m.focus + 2) % 3
	case "l", "right", "enter":
		if m.focus < paneDetail {
			m.focus++
		}
	case "h", "left":
		if m.focus > paneFiles {
			m.focus--
		}
	case "/":
		if m.focus == paneDetail {
			m.focus = paneTests
		}
		m.mode = modeFilter
		if m.focus == paneFiles {
			m.input = m.fileQuery
		} else {
			m.input = m.filter.Query
		}
	case "esc":
		return m.clearFilter()
	case "v":
		m.toggle(vectors.Valid)
	case "i":
		m.toggle(vectors.Invalid)
	case "a":
		m.toggle(vectors.Acceptable)
	case "f":
		if m.cur != nil {
			m.flags = append([]string{""}, m.cur.Flags()...)
			m.flagAt = 0
			for i, f := range m.flags {
				if f == m.filter.Flag {
					m.flagAt = i
				}
			}
			m.mode = modeFlags
		}
	case "y":
		if t := m.selectedTest(); t != nil {
			m.status = fmt.Sprintf("copied tcId %d as JSON", t.TcID)
			return tea.SetClipboard(t.Raw.JSON())
		}
		m.status = "no test selected to copy"
	case "Y":
		if info := m.selectedInfo(); info != nil {
			m.status = "copied " + info.Path
			return tea.SetClipboard(info.Path)
		}
		m.status = "no file selected to copy"
	default:
		return m.move(s)
	}
	return nil
}

func (m *Model) toggle(result string) {
	m.filter.Hide[result] = !m.filter.Hide[result]
	m.applyTestFilter()
	verb := "showing"
	if m.filter.Hide[result] {
		verb = "hiding"
	}
	m.status = verb + " " + result + " tests"
}

// clearFilter drops the filters of the focused list.
func (m *Model) clearFilter() tea.Cmd {
	if m.focus == paneFiles {
		if m.fileQuery == "" {
			return nil
		}
		m.fileQuery = ""
		m.applyFileFilter()
		return m.selectFile()
	}
	if m.filter.Active() {
		m.filter = vectors.Filter{Hide: map[string]bool{}}
		m.applyTestFilter()
		m.status = "test filters cleared"
	}
	return nil
}

// move handles the cursor keys of the focused pane.
func (m *Model) move(s string) tea.Cmd {
	_, _, _, testsH, detailH := m.layout()
	page := map[pane]int{paneFiles: m.h - 4, paneTests: testsH - 2, paneDetail: detailH - 2}[m.focus]
	page = max(page, 1)
	var d int
	switch s {
	case "j", "down":
		d = 1
	case "k", "up":
		d = -1
	case "ctrl+d":
		d = page / 2
	case "ctrl+u":
		d = -page / 2
	case "pgdown", "space", "ctrl+f":
		d = page
	case "pgup", "ctrl+b":
		d = -page
	case "g", "home":
		d = -1 << 30
	case "G", "end":
		d = 1 << 30
	default:
		return nil
	}
	switch m.focus {
	case paneFiles:
		m.fileCur = clamp(m.fileCur+d, 0, len(m.fileView)-1)
		return m.selectFile()
	case paneTests:
		m.testCur = clamp(m.testCur+d, 0, len(m.testView)-1)
		m.detailOff = 0
	case paneDetail:
		m.detailOff = clamp(m.detailOff+d, 0, 1<<30) // the view clamps the top
	}
	return nil
}

func (m *Model) keyFilter(k tea.KeyPressMsg) tea.Cmd {
	if k.Mod&tea.ModAlt != 0 && k.Code != tea.KeyBackspace {
		// Esc and then a key, typed fast or over a slow link, arrive as
		// alt+key: clear the filter as esc does, then act on the key.
		m.mode = modeNormal
		m.input = ""
		cmd := m.applyInput()
		k.Mod &^= tea.ModAlt
		return tea.Batch(cmd, m.key(k))
	}
	switch s := k.String(); s {
	case "enter":
		m.mode = modeNormal
		return nil
	case "esc":
		m.mode = modeNormal
		m.input = ""
	case "backspace":
		if r := []rune(m.input); len(r) > 0 {
			m.input = string(r[:len(r)-1])
		}
	case "ctrl+u":
		m.input = ""
	case "ctrl+w", "alt+backspace": // delete a word
		m.input = strings.TrimRight(m.input, " ")
		m.input = m.input[:strings.LastIndex(m.input, " ")+1]
	default:
		if k.Text == "" {
			return nil
		}
		m.input += k.Text
	}
	return m.applyInput()
}

func (m *Model) keyFlags(s string) tea.Cmd {
	switch s {
	case "esc", "q", "f":
		m.mode = modeNormal
	case "enter":
		m.mode = modeNormal
		m.filter.Flag = m.flags[m.flagAt]
		m.applyTestFilter()
		m.focus = paneTests
	case "j", "down":
		m.flagAt = clamp(m.flagAt+1, 0, len(m.flags)-1)
	case "k", "up":
		m.flagAt = clamp(m.flagAt-1, 0, len(m.flags)-1)
	case "g", "home":
		m.flagAt = 0
	case "G", "end":
		m.flagAt = len(m.flags) - 1
	}
	return nil
}

func clamp(v, lo, hi int) int {
	if hi < lo {
		hi = lo
	}
	return min(max(v, lo), hi)
}
