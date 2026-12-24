//go:build linux

package node

import (
	"syscall"
	"time"
)

// machineUptime returns how long the computer has been running using sysinfo(2),
// not /proc which the service file hides (MSH-028).
func machineUptime() (time.Duration, bool) {
	var info syscall.Sysinfo_t
	if err := syscall.Sysinfo(&info); err != nil || info.Uptime < 0 {
		return 0, false
	}
	return time.Duration(info.Uptime) * time.Second, true
}
