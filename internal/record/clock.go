//go:build unix

package record

import (
	"time"

	"golang.org/x/sys/unix"
)

// Now reads the wall and monotonic clocks together.
func Now() (Clock, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return Clock{}, err
	}
	return Clock{WallNS: time.Now().UnixNano(), MonoNS: ts.Nano()}, nil
}
