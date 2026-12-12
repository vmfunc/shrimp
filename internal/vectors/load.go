package vectors

import (
	"bytes"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Group is one test group: the parameters shared by its tests.
type Group struct {
	Index  int // position in the file, from 0
	Type   string
	Fields []Field // everything but the tests
	Tests  int
}

// Test is one test vector.
type Test struct {
	TcID    int
	Comment string
	Result  string
	Flags   []string
	Fields  []Field // inputs and expected outputs: everything but the above
	Group   *Group
	Raw     Value

	hay string
}

// File is a fully loaded vector file.
type File struct {
	Info      Info
	Groups    []*Group
	Tests     []*Test
	FlagCount map[string]int // tests carrying each flag
}

// Load reads every vector of the file at path.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f := &File{Info: Info{Path: path, Name: Name(path), Counts: map[string]int{}}, FlagCount: map[string]int{}}
	if err := f.Info.fill(b); err != nil {
		return nil, err
	}
	f.Info.buildHay()
	root, err := ParseValue(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	groups, _ := root.Get("testGroups")
	for gi, gv := range groups.Items {
		g := &Group{Index: gi}
		var tests Value
		for _, fld := range gv.Fields {
			switch fld.Key {
			case "tests":
				tests = fld.Val
			case "type":
				g.Type = fld.Val.Str
				g.Fields = append(g.Fields, fld)
			default:
				g.Fields = append(g.Fields, fld)
			}
		}
		g.Tests = len(tests.Items)
		f.Groups = append(f.Groups, g)
		for _, tv := range tests.Items {
			t := &Test{Group: g, Raw: tv}
			for _, fld := range tv.Fields {
				switch fld.Key {
				case "tcId":
					t.TcID, _ = strconv.Atoi(fld.Val.Str)
				case "comment":
					t.Comment = fld.Val.Str
				case "result":
					t.Result = fld.Val.Str
				case "flags":
					for _, it := range fld.Val.Items {
						t.Flags = append(t.Flags, it.Str)
						f.FlagCount[it.Str]++
					}
				default:
					t.Fields = append(t.Fields, fld)
				}
			}
			t.hay = strings.ToLower(strings.Join(append([]string{
				strconv.Itoa(t.TcID), t.Comment, t.Result, g.Type,
			}, t.Flags...), "\x00"))
			f.Tests = append(f.Tests, t)
		}
	}
	return f, nil
}

// Flags lists the flags used by the file's tests, most used first.
func (f *File) Flags() []string {
	flags := make([]string, 0, len(f.FlagCount))
	for flag := range f.FlagCount {
		flags = append(flags, flag)
	}
	sort.Slice(flags, func(i, j int) bool {
		a, b := flags[i], flags[j]
		if f.FlagCount[a] != f.FlagCount[b] {
			return f.FlagCount[a] > f.FlagCount[b]
		}
		return a < b
	})
	return flags
}

// Filter selects tests.
type Filter struct {
	Query string          // space-separated terms, all of which must match
	Hide  map[string]bool // results to leave out
	Flag  string          // when set, only tests carrying this flag
}

// Active reports whether the filter leaves anything out.
func (flt Filter) Active() bool {
	if strings.TrimSpace(flt.Query) != "" || flt.Flag != "" {
		return true
	}
	for _, hidden := range flt.Hide {
		if hidden {
			return true
		}
	}
	return false
}

// Filter returns the indexes into f.Tests of the tests flt selects. A term
// matches a test's id, comment, result, flags, group type or any field value,
// so a fragment of a key or signature finds its vector.
func (f *File) Filter(flt Filter) []int {
	terms := strings.Fields(strings.ToLower(flt.Query))
	out := make([]int, 0, len(f.Tests))
	for i, t := range f.Tests {
		if flt.Hide[t.Result] {
			continue
		}
		if flt.Flag != "" && !hasFlag(t, flt.Flag) {
			continue
		}
		if t.matches(terms) {
			out = append(out, i)
		}
	}
	return out
}

func hasFlag(t *Test, flag string) bool {
	for _, f := range t.Flags {
		if f == flag {
			return true
		}
	}
	return false
}

func (t *Test) matches(terms []string) bool {
	for _, term := range terms {
		if strings.Contains(t.hay, term) {
			continue
		}
		if !fieldsContain(t.Fields, term) {
			return false
		}
	}
	return true
}

func fieldsContain(fields []Field, term string) bool {
	for _, f := range fields {
		if valueContains(f.Val, term) {
			return true
		}
	}
	return false
}

func valueContains(v Value, term string) bool {
	switch v.Kind {
	case Object:
		return fieldsContain(v.Fields, term)
	case Array:
		for _, it := range v.Items {
			if valueContains(it, term) {
				return true
			}
		}
		return false
	}
	return strings.Contains(strings.ToLower(v.Str), term)
}
