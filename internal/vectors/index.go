package vectors

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// Results a test can expect, in display order.
const (
	Valid      = "valid"
	Invalid    = "invalid"
	Acceptable = "acceptable"
)

// Note documents one flag of a vector file.
type Note struct {
	BugType     string   `json:"bugType"`
	Description string   `json:"description"`
	Effect      string   `json:"effect"`
	CVEs        []string `json:"cves"`
	Links       []string `json:"links"`
}

// UnmarshalJSON accepts the older form, where a note is just its description.
func (n *Note) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*n = Note{Description: s}
		return nil
	}
	type plain Note
	return json.Unmarshal(b, (*plain)(n))
}

// lines is a header that may be a string or a list of strings.
type lines []string

func (l *lines) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) == nil {
		*l = lines{s}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(l))
}

// Info is the summary of one vector file: everything the file list and the
// flag legend need, without the vectors themselves.
type Info struct {
	Path      string
	Name      string // file name without _test.json
	Algorithm string
	Schema    string
	Header    string
	Groups    int
	Tests     int
	Counts    map[string]int // by result
	Types     []string       // distinct group types
	Notes     map[string]Note
	Err       error // set when the file could not be read

	hay string
}

type rawFile struct {
	Algorithm  string          `json:"algorithm"`
	Schema     string          `json:"schema"`
	Header     lines           `json:"header"`
	Notes      map[string]Note `json:"notes"`
	TestGroups []struct {
		Type  string `json:"type"`
		Tests []struct {
			Result string `json:"result"`
		} `json:"tests"`
	} `json:"testGroups"`
}

// Name is the display name of a vector file path.
func Name(path string) string {
	n := strings.TrimSuffix(filepath.Base(path), ".json")
	return strings.TrimSuffix(n, "_test")
}

// ReadInfo summarises one vector file.
func ReadInfo(path string) Info {
	info := Info{Path: path, Name: Name(path), Counts: map[string]int{}}
	b, err := os.ReadFile(path)
	if err == nil {
		err = info.fill(b)
	}
	info.Err = err
	info.hay = strings.ToLower(info.Name)
	if err == nil {
		info.buildHay()
	}
	return info
}

func (info *Info) fill(b []byte) error {
	var raw rawFile
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if raw.TestGroups == nil {
		return fmt.Errorf("no testGroups: not a Wycheproof vector file")
	}
	info.Algorithm = raw.Algorithm
	info.Schema = raw.Schema
	info.Header = strings.Join(raw.Header, " ")
	info.Notes = raw.Notes
	info.Groups = len(raw.TestGroups)
	seen := map[string]bool{}
	for _, g := range raw.TestGroups {
		if g.Type != "" && !seen[g.Type] {
			seen[g.Type] = true
			info.Types = append(info.Types, g.Type)
		}
		info.Tests += len(g.Tests)
		for _, t := range g.Tests {
			info.Counts[t.Result]++
		}
	}
	return nil
}

func (info *Info) buildHay() {
	parts := []string{info.Name, info.Algorithm, info.Schema}
	parts = append(parts, info.Types...)
	for flag, n := range info.Notes {
		parts = append(parts, flag, n.BugType)
		parts = append(parts, n.CVEs...)
	}
	info.hay = strings.ToLower(strings.Join(parts, "\x00"))
}

// Match reports whether every space-separated term of query occurs in the
// file's name, algorithm, schema, group types, flag names, bug types or CVEs.
func (info *Info) Match(query string) bool {
	for _, term := range strings.Fields(strings.ToLower(query)) {
		if !strings.Contains(info.hay, term) {
			return false
		}
	}
	return true
}

// Index summarises every vector file in dir, sorted by name. Files that
// cannot be parsed are kept, with Err set.
func Index(dir string) ([]Info, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no .json vector files in %s", dir)
	}
	sort.Strings(paths)
	infos := make([]Info, len(paths))
	var wg sync.WaitGroup
	next := make(chan int)
	for range runtime.NumCPU() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				infos[i] = ReadInfo(paths[i])
			}
		}()
	}
	for i := range paths {
		next <- i
	}
	close(next)
	wg.Wait()
	return infos, nil
}

// Totals sums test counts by result over infos.
func Totals(infos []Info) (tests int, counts map[string]int) {
	counts = map[string]int{}
	for i := range infos {
		tests += infos[i].Tests
		for r, n := range infos[i].Counts {
			counts[r] += n
		}
	}
	return tests, counts
}
