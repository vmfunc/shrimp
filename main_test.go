package main

import (
	"flag"
	"reflect"
	"testing"
)

func TestParse(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	w := fs.Int("width", 60, "")
	m := fs.Bool("mock", false, "")
	pos := parse(fs, []string{"db", "SELECT 1", "--width", "40", "--mock"})
	if !reflect.DeepEqual(pos, []string{"db", "SELECT 1"}) || *w != 40 || !*m {
		t.Errorf("pos %q width %d mock %v", pos, *w, *m)
	}
	fs = flag.NewFlagSet("t", flag.ContinueOnError)
	fs.Bool("mock", false, "")
	pos = parse(fs, []string{"--mock", "up", "--", "run", "--model", "x"})
	if !reflect.DeepEqual(pos, []string{"up", "run", "--model", "x"}) {
		t.Errorf("after --: %q", pos)
	}
}
