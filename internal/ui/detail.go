package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"github.com/vmfunc/shrimp/internal/vectors"
)

// keyCol is the widest a field name column gets before values wrap under it.
const keyCol = 22

// fieldLines renders flattened fields as an aligned key/value list.
func fieldLines(fields []vectors.Field, w int) []string {
	flat := vectors.Flatten(fields)
	kw := 0
	for _, f := range flat {
		kw = max(kw, ansi.StringWidth(f.Path))
	}
	kw = min(kw, keyCol, max(w/3, 4))
	var out []string
	for _, f := range flat {
		out = append(out, kvLines(f.Path, f.Val, kw, w)...)
	}
	return out
}

func kvLines(key string, v vectors.Value, kw, w int) []string {
	indent := "  "
	vw := w - kw - len(indent) - 2
	text := v.Text()
	note := ""
	if v.Kind == vectors.String {
		switch {
		case text == "":
			text, note = "", "empty"
		case isHex(text):
			n := len(text) / 2
			note = fmt.Sprintf("%d byte", n)
			if n != 1 {
				note += "s"
			}
			if s, ok := hexASCII(text); ok && n <= 64 {
				note += fmt.Sprintf(" · %q", s)
			}
		}
	}
	var vals []string
	if text != "" {
		for _, part := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
			vals = append(vals, wrap(part, vw)...)
		}
	}
	if note != "" {
		last := len(vals) - 1
		if last >= 0 && ansi.StringWidth(vals[last])+ansi.StringWidth(note)+3 <= vw {
			vals[last] += sDim.Render("  " + note)
		} else {
			vals = append(vals, sDim.Render(note))
		}
	}
	if len(vals) == 0 {
		vals = []string{""}
	}
	out := make([]string, 0, len(vals))
	label := sKey.Render(fit(key, kw))
	if ansi.StringWidth(key) > kw { // name too long for the column: own line
		out = append(out, indent+sKey.Render(ansi.Truncate(key, w-len(indent), "…")))
		label = strings.Repeat(" ", kw)
	}
	for i, val := range vals {
		if i > 0 {
			label = strings.Repeat(" ", kw)
		}
		out = append(out, indent+label+"  "+val)
	}
	return out
}

// noteLines explains one flag from the file's notes.
func noteLines(flag string, n vectors.Note, known bool, w int) []string {
	head := "  " + sBold.Render(flag)
	if n.BugType != "" {
		head += "  " + sAccept.Render(n.BugType)
	}
	out := []string{head}
	if !known {
		return append(out, "    "+sDim.Render("not documented in this file's notes"))
	}
	add := func(label, text string) {
		if text == "" {
			return
		}
		for i, l := range wrap(label+text, w-4) {
			if i == 0 && label != "" {
				l = sDim.Render(label) + strings.TrimPrefix(l, label)
			}
			out = append(out, "    "+l)
		}
	}
	add("", n.Description)
	add("effect: ", n.Effect)
	if len(n.CVEs) > 0 {
		for _, l := range wrap(strings.Join(n.CVEs, " "), w-4) {
			out = append(out, "    "+sInvalid.Render(l))
		}
	}
	for _, link := range n.Links {
		out = append(out, "    "+sDim.Render(ansi.Truncate(link, w-4, "…")))
	}
	return out
}

// detailLines is the whole detail pane for one test: what it is, why its
// flags matter, its inputs, and the group parameters it runs under.
func detailLines(f *vectors.File, t *vectors.Test, w int) []string {
	rs := resultStyle(t.Result)
	head := fmt.Sprintf("%s  %s", sBold.Render(fmt.Sprintf("tcId %d", t.TcID)), rs.Render(glyph(t.Result)+" "+t.Result))
	head += sDim.Render(fmt.Sprintf("  group %d/%d", t.Group.Index+1, len(f.Groups)))
	if t.Group.Type != "" {
		head += sDim.Render(" · " + t.Group.Type)
	}
	out := []string{head}
	if t.Comment != "" {
		out = append(out, wrap(t.Comment, w)...)
	} else {
		out = append(out, sDim.Render("(no comment)"))
	}
	section := func(name string) { out = append(out, "", sHead.Render(name)) }
	if len(t.Flags) > 0 {
		section("flags")
		for _, flag := range t.Flags {
			n, ok := f.Info.Notes[flag]
			out = append(out, noteLines(flag, n, ok, w)...)
		}
	}
	section("test")
	if len(t.Fields) == 0 {
		out = append(out, sDim.Render("  no fields"))
	}
	out = append(out, fieldLines(t.Fields, w)...)
	section(fmt.Sprintf("group %d", t.Group.Index+1))
	out = append(out, fieldLines(t.Group.Fields, w)...)
	section("file")
	meta := []vectors.Field{
		{Key: "name", Val: vectors.Value{Kind: vectors.Number, Str: f.Info.Name}},
		{Key: "algorithm", Val: vectors.Value{Kind: vectors.Number, Str: f.Info.Algorithm}},
		{Key: "schema", Val: vectors.Value{Kind: vectors.Number, Str: f.Info.Schema}},
	}
	if f.Info.Header != "" {
		meta = append(meta, vectors.Field{Key: "header", Val: vectors.Value{Kind: vectors.Number, Str: f.Info.Header}})
	}
	out = append(out, fieldLines(meta, w)...)
	return out
}
