package vectors

import (
	"strings"
	"testing"
	"time"
)

// A file of nothing but brackets is refused, quickly. Indenting one used to
// take memory in the square of its depth.
func TestDeepNestingIsRefused(t *testing.T) {
	for _, open := range []string{"[", `{"a":`} {
		start := time.Now()
		_, err := ParseValue(strings.NewReader(strings.Repeat(open, 20000)))
		if err == nil || !strings.Contains(err.Error(), "deep") {
			t.Errorf("%q repeated: %v", open, err)
		}
		if time.Since(start) > 2*time.Second {
			t.Errorf("%q repeated took %v", open, time.Since(start))
		}
	}
	v, err := ParseValue(strings.NewReader(strings.Repeat("[", 60) + "1" + strings.Repeat("]", 60)))
	if err != nil || v.Kind != Array {
		t.Fatalf("60 levels should parse: %v", err)
	}
}
