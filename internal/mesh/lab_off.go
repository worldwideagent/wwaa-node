//go:build !lab

package mesh

import "net/netip"

// labGroup is a rule of the fault lab. A real node has none.
func labGroup(netip.Addr) (string, bool) { return "", false }
