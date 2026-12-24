package node

import (
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Epoch is the common zero of a run that goes faster than real time. It is also
// the date of every identity in the lab, so that one seed gives one identity.
var Epoch = time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)

// Clock is the wall clock of the node. In the lab it can run faster than real
// time (every node of a run uses the same speed), be wrong by an offset, or stand
// still. Forward never goes back and is not touched by the clock file (MSH-031).
type Clock struct {
	speed  float64
	start  time.Time
	file   string
	offset atomic.Int64 // milliseconds
	freeze atomic.Int64 // Unix milliseconds, 0 when the clock runs
}

func NewClock(speed float64, file string) *Clock {
	if speed < 1 {
		speed = 1
	}
	c := &Clock{speed: speed, start: time.Now(), file: file}
	if file != "" {
		c.read()
		go func() {
			for range time.Tick(500 * time.Millisecond) {
				c.read()
			}
		}()
	}
	return c
}

func (c *Clock) read() {
	b, err := os.ReadFile(c.file)
	if err != nil {
		return
	}
	w := strings.Fields(string(b))
	if len(w) != 2 {
		return
	}
	n, err := strconv.ParseInt(w[1], 10, 64)
	if err != nil {
		return
	}
	switch w[0] {
	case "offset":
		c.freeze.Store(0)
		c.offset.Store(n)
	case "freeze":
		c.freeze.Store(n)
	}
}

func (c *Clock) Now() time.Time {
	if f := c.freeze.Load(); f != 0 {
		return time.UnixMilli(f).UTC()
	}
	now := time.Now()
	if c.speed != 1 {
		now = Epoch.Add(time.Duration(float64(now.Sub(Epoch)) * c.speed))
	}
	return now.Add(time.Duration(c.offset.Load()) * time.Millisecond).UTC()
}

// Forward is the time since the start, measured with the clock that only runs forward.
func (c *Clock) Forward() time.Duration {
	return time.Duration(float64(time.Since(c.start)) * c.speed)
}

// Real turns a duration of the text into the time to wait in this run.
func (c *Clock) Real(d time.Duration) time.Duration {
	return time.Duration(float64(d) / c.speed)
}
