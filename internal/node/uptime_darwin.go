//go:build darwin

package node

import (
	"encoding/binary"
	"syscall"
	"time"
)

// machineUptime returns how long the computer has been running using kern.boottime (MSH-028).
// syscall.Sysctl strips only a single trailing NUL byte from the struct timeval payload,
// leaving the 8-byte little-endian tv_sec field intact on 64-bit macOS.
func machineUptime() (time.Duration, bool) {
	raw, err := syscall.Sysctl("kern.boottime")
	if err != nil || len(raw) < 8 {
		return 0, false
	}
	b := []byte(raw)
	sec := int64(binary.LittleEndian.Uint64(b[:8]))
	if sec <= 0 {
		return 0, false
	}
	up := time.Since(time.Unix(sec, 0))
	if up < 0 {
		return 0, false
	}
	return up, true
}
