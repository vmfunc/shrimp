package ui

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/charmbracelet/x/ansi"
)

// Frame is one screen the app drew: the "app" layer of a recording.
type Frame struct {
	Seq    int    `json:"seq"`
	TNS    int64  `json:"t_ns"` // wall clock, Unix nanoseconds
	Cols   int    `json:"cols"`
	Rows   int    `json:"rows"`
	Focus  string `json:"focus"`
	File   string `json:"file"`
	TcID   int    `json:"tc_id"`
	Result string `json:"result"`
	Text   string `json:"text"` // the screen without escape codes
}

// Tracer appends each distinct screen to a JSON-lines file.
type Tracer struct {
	f     *os.File
	enc   *json.Encoder
	seq   int
	last  string
	text  string // what identified the last screen seen
	moved bool   // an animation was running at the last screen seen
}

// NewTracer starts a trace at path.
func NewTracer(path string) (*Tracer, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	return &Tracer{f: f, enc: json.NewEncoder(f)}, nil
}

func (t *Tracer) record(m *Model, content string) {
	if t == nil || content == t.last {
		return
	}
	t.last = content
	fr := Frame{Seq: t.seq, TNS: time.Now().UnixNano(), Cols: m.w, Rows: m.h, Focus: m.focus.String(), Text: ansi.Strip(content)}
	if m.cur != nil {
		fr.File = m.cur.Info.Name
		if tc := m.selectedTest(); tc != nil {
			fr.TcID, fr.Result = tc.TcID, tc.Result
		}
	}
	// An animation that only changed colours is not a new screen, and neither
	// is the plain screen it settles back to. A change of focus or selection
	// is one, even when the text stays the same.
	key := fmt.Sprint(fr.Focus, "\x00", fr.File, "\x00", fr.TcID, "\x00", fr.Text)
	moving := m.moving()
	same := key == t.text && (moving || t.moved)
	t.text, t.moved = key, moving
	if same {
		return
	}
	t.seq++
	_ = t.enc.Encode(fr)
}

// Close flushes the trace.
func (t *Tracer) Close() error {
	if t == nil {
		return nil
	}
	return t.f.Close()
}
