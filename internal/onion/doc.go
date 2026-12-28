// Package onion provides optional Tor v3 transport for WWAP nodes.
package onion

import "time"

const (
	// IdleTimeout is the most an attempt may wait for a byte from the node.
	IdleTimeout = 120 * time.Second
	// AttemptTimeout is the absolute lifetime of an attempt.
	AttemptTimeout = 600 * time.Second
)
