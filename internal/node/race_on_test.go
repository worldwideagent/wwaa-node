//go:build race

package node

import "time"

// The race detector makes a program 5 to 15 times slower. A signature of the slow suite then takes seconds, and a node
// that is closed meanwhile would end the whole test program after 10 seconds.
const raceDetector = true

func init() { closeWaitLimit = 2 * time.Minute }
