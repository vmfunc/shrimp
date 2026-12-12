//go:build !unix

package record

import (
	"errors"
	"time"
)

// Now reads the wall clock. The monotonic clock that stamps ebpf frames is
// a Linux kernel clock, and the capture runs on Linux; this build is not
// where that pairing is made.
func Now() (Clock, error) {
	return Clock{WallNS: time.Now().UnixNano()}, errors.New("the kernel's monotonic clock is read on Linux only")
}
