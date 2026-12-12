package vectors

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const fixtures = "testdata/testvectors_v1"

func TestIndex(t *testing.T) {
	infos, err := Index(fixtures)
	if err != nil {
		t.Fatal(err)
	}
	if len(infos) != 3 {
		t.Fatalf("got %d files, want 3", len(infos))
	}
	if infos[0].Name != "broken" || infos[0].Err == nil {
		t.Errorf("broken file: name %q err %v, want an error kept on the entry", infos[0].Name, infos[0].Err)
	}
	e := infos[1]
	if e.Name != "ecdsa_demo" || e.Algorithm != "ECDSA" || e.Tests != 4 || e.Groups != 2 {
		t.Errorf("ecdsa summary = %+v", e)
	}
	want := map[string]int{Valid: 1, Invalid: 2, Acceptable: 1}
	if !reflect.DeepEqual(e.Counts, want) {
		t.Errorf("counts = %v, want %v", e.Counts, want)
	}
	if e.Header != "Demo vectors for tests." {
		t.Errorf("header = %q", e.Header)
	}
	if e.Notes["Legacy"].Description != "plain string note" {
		t.Errorf("string note not accepted: %+v", e.Notes["Legacy"])
	}
	if infos[2].Header != "single string header" {
		t.Errorf("string header = %q", infos[2].Header)
	}
	tests, counts := Totals(infos)
	if tests != 5 || counts[Valid] != 2 {
		t.Errorf("totals = %d %v", tests, counts)
	}
}

func TestInfoMatch(t *testing.T) {
	info := ReadInfo(filepath.Join(fixtures, "ecdsa_demo_test.json"))
	for query, want := range map[string]bool{
		"":               true,
		"ecdsa":          true,
		"ECDSA demo":     true,
		"cve-2020-14966": true, // by CVE
		"ber_encoding":   true, // by bug type
		"ecdsaverify":    true, // by group type
		"hmac":           false,
		"ecdsa hmac":     false,
	} {
		if got := info.Match(query); got != want {
			t.Errorf("Match(%q) = %v, want %v", query, got, want)
		}
	}
}

func TestLoad(t *testing.T) {
	f, err := Load(filepath.Join(fixtures, "ecdsa_demo_test.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Groups) != 2 || len(f.Tests) != 4 {
		t.Fatalf("groups %d tests %d", len(f.Groups), len(f.Tests))
	}
	tc := f.Tests[1]
	if tc.TcID != 2 || tc.Result != Invalid || tc.Comment != "long form encoding" || tc.Group != f.Groups[0] {
		t.Errorf("test 2 = %+v", tc)
	}
	var keys []string
	for _, fld := range tc.Fields {
		keys = append(keys, fld.Key)
	}
	if !reflect.DeepEqual(keys, []string{"msg", "sig"}) {
		t.Errorf("test fields = %v, want msg, sig in file order", keys)
	}
	var gkeys []string
	for _, fl := range Flatten(f.Groups[0].Fields) {
		gkeys = append(gkeys, fl.Path)
	}
	wantG := []string{"type", "publicKey.type", "publicKey.curve", "publicKey.keySize", "sha"}
	if !reflect.DeepEqual(gkeys, wantG) {
		t.Errorf("group paths = %v, want %v", gkeys, wantG)
	}
	if got := f.Flags(); !reflect.DeepEqual(got, []string{"ValidSignature", "BerEncodedSignature", "Legacy"}) {
		t.Errorf("flags = %v", got)
	}
	js := tc.Raw.JSON()
	if !strings.HasPrefix(js, "{\n  \"tcId\": 2,\n  \"comment\": \"long form encoding\",\n  \"flags\": [\n    \"BerEncodedSignature\"\n  ],") {
		t.Errorf("JSON not in file order:\n%s", js)
	}
	if _, err := Load(filepath.Join(fixtures, "broken.json")); err == nil {
		t.Error("broken file loaded without error")
	}
}

func TestFilter(t *testing.T) {
	f, err := Load(filepath.Join(fixtures, "ecdsa_demo_test.json"))
	if err != nil {
		t.Fatal(err)
	}
	ids := func(flt Filter) []int {
		var out []int
		for _, i := range f.Filter(flt) {
			out = append(out, f.Tests[i].TcID)
		}
		return out
	}
	cases := []struct {
		name string
		flt  Filter
		want []int
	}{
		{"none", Filter{}, []int{1, 2, 3, 4}},
		{"comment", Filter{Query: "ENCODING"}, []int{2}},
		{"flag name", Filter{Query: "legacy"}, []int{3}},
		{"field value", Filter{Query: "deadbeef"}, []int{2}},
		{"all terms", Filter{Query: "invalid empty"}, []int{4}},
		{"hide", Filter{Hide: map[string]bool{Invalid: true}}, []int{1, 3}},
		{"flag", Filter{Flag: "ValidSignature"}, []int{1, 3}},
		{"flag and hide", Filter{Flag: "ValidSignature", Hide: map[string]bool{Valid: true}}, []int{3}},
		{"nothing", Filter{Query: "zzz"}, nil},
	}
	for _, c := range cases {
		if got := ids(c.flt); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
	if (Filter{}).Active() || !(Filter{Flag: "x"}).Active() || (Filter{Hide: map[string]bool{Valid: false}}).Active() {
		t.Error("Active wrong")
	}
}

func TestLocate(t *testing.T) {
	if d, ok := VectorDir("testdata"); !ok || d != filepath.Join("testdata", "testvectors_v1") {
		t.Errorf("checkout root: %q %v", d, ok)
	}
	if d, ok := VectorDir(fixtures); !ok || d != fixtures {
		t.Errorf("vector dir itself: %q %v", d, ok)
	}
	empty := t.TempDir()
	if _, ok := VectorDir(empty); ok {
		t.Error("empty dir accepted")
	}
	if _, _, err := Locate(empty); err == nil {
		t.Error("Locate of a path without vectors should fail")
	}
	t.Setenv("WYCHEPROOF_DIR", "testdata")
	if d, found, err := Locate(""); err != nil || !found || d != filepath.Join("testdata", "testvectors_v1") {
		t.Errorf("env: %q %v %v", d, found, err)
	}
	_ = os.Unsetenv("WYCHEPROOF_DIR")
}
