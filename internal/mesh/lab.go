//go:build lab

package mesh

import "net/netip"

// LabGroups is a switch for the fault lab only, and unset in every real node. All
// containers of the lab lie in one block of 16 bits, which is one address group of
// section 2. With the switch, a longer prefix inside `In` counts as a group.
var LabGroups struct {
	In   netip.Prefix
	Bits int
}

func labGroup(ip netip.Addr) (string, bool) {
	if LabGroups.Bits == 0 || !LabGroups.In.Contains(ip) {
		return "", false
	}
	return netip.PrefixFrom(ip, LabGroups.Bits).Masked().String(), true
}
