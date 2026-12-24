//go:build !linux && !darwin

package node

import "time"

func machineUptime() (time.Duration, bool) { return 0, false }
