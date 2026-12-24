package node

import "testing"

// TestKeys: with -keys N a node signs records under N keys, and others still read its lab name.
func TestKeys(t *testing.T) {
	for _, want := range []int{0, 2, 3, 9} {
		cfg := config(t, 1)
		cfg.Keys = want
		n, _ := opened(t, cfg)
		if err := n.signRecords(); err != nil {
			t.Fatal(err)
		}
		listings := 0
		for _, h := range n.held(false) {
			if h.Issuer == n.self.ID && h.Type == "wwap.listing" {
				listings++
			}
		}
		if listings != max(want, 2)-1 { // the node record has no key of its own beside id
			t.Errorf("-keys %d: %d listings", want, listings)
		}
	}
}
