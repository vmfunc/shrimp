package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"sort"
)

type vectorFile struct {
	Notes map[string]struct {
		BugType string `json:"bugType"`
	} `json:"notes"`
	TestGroups []struct {
		Tests []Vector `json:"tests"`
	} `json:"testGroups"`
}

// A Finding is one vector an implementation got wrong.
type Finding struct {
	TcID    int
	Flag    string
	BugType string
	Comment string
	What    string // what the implementation did
}

// Report is the outcome of running every vector.
type Report struct {
	Tests    int
	Findings []Finding
	ByFlag   map[string]int // findings per flag
	Notes    map[string]string
}

func unhex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// RunFile runs every vector of a Wycheproof AEAD file against an AEAD with a fault.
func RunFile(path string, fault Fault) (*Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return RunJSON(b, fault)
}

// RunJSON is RunFile for a file already read.
func RunJSON(b []byte, fault Fault) (*Report, error) {
	var f vectorFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	rep := &Report{ByFlag: map[string]int{}, Notes: map[string]string{}}
	for flag, n := range f.Notes {
		rep.Notes[flag] = n.BugType
	}
	for _, g := range f.TestGroups {
		for _, t := range g.Tests {
			rep.Tests++
			what := Check(t, fault)
			if what == "" {
				continue
			}
			flag := "(none)"
			if len(t.Flags) > 0 {
				flag = t.Flags[0]
			}
			rep.Findings = append(rep.Findings, Finding{t.TcID, flag, rep.Notes[flag], t.Comment, what})
			rep.ByFlag[flag]++
		}
	}
	sort.Slice(rep.Findings, func(i, j int) bool { return rep.Findings[i].TcID < rep.Findings[j].TcID })
	return rep, nil
}

// Check runs one vector. It returns what the implementation did wrong, or "".
func Check(t Vector, fault Fault) string {
	a := &AEAD{fault: fault}
	copy(a.key[:], unhex(t.Key))
	nonce, ad, msg := unhex(t.IV), unhex(t.AAD), unhex(t.Msg)
	sealed := append(unhex(t.CT), unhex(t.Tag)...)
	pt, err := a.Open(nonce, sealed, ad)
	switch {
	case t.Result == "invalid" && err == nil:
		return "accepted a ciphertext it must reject"
	case t.Result == "invalid":
		return ""
	case err != nil:
		return "rejected a valid ciphertext"
	case !bytes.Equal(pt, msg):
		return "decrypted to the wrong plaintext"
	}
	if out, err := a.Seal(nonce, msg, ad); err != nil || !bytes.Equal(out, sealed) {
		return "sealed to a different tag"
	}
	return ""
}
