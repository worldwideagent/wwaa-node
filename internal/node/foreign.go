package node

import (
	"crypto/sha256"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/mesh"
	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

var (
	foreignTestHook func(place string, raw []byte) // assigned only by foreign_test.go
	foreignExit     = os.Exit
	foreignMu       sync.Mutex
	foreignAt       = map[string]time.Time{}
)

func noteForeign(n *Node, place, group, kind string, raw []byte, value any, fatal bool) {
	now, mu, at := time.Now(), &foreignMu, foreignAt
	if n != nil {
		mu, at = &n.panicMu, n.panicAt
		n.count.Errors.Add(1)
	}
	if !fatal {
		mu.Lock()
		ok := now.Sub(at[place]) >= time.Minute
		if ok {
			at[place] = now
		}
		mu.Unlock()
		if !ok {
			return
		}
	}
	if kind != "object" && !wwap.KnownType(kind) {
		kind = "unknown"
	}
	more := obj{"place": place, "group": group, "kind": kind, "panic": fmt.Sprintf("%T", value), "sha256": "unknown", "fatal": fatal}
	if raw != nil {
		more["sha256"] = fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	if fatal && n != nil {
		more["folder"] = n.cfg.Dir
	}
	if n != nil && n.cfg.Out != nil && n.clock != nil {
		n.log("foreign_panic", more)
		if !fatal { // an operator command on a stopped node has no log, and it must not end without a word
			return
		}
	}
	log.Printf("foreign panic: %v", more)
}

type foreignPanic struct {
	raw   []byte
	value any
}

// foreign runs work on foreign bytes and ends only if a store change was in progress.
func foreign(n *Node, place, group string, raw []byte, lock bool, work func()) bool {
	return runForeign(n, place, group, raw, lock, work)
}
func runForeign(n *Node, place, group string, raw []byte, lock bool, work func()) (bad bool) {
	if lock {
		n.mu.Lock()
		if n.hold != nil {
			n.hold.ClearChanging()
		}
	}
	defer func() {
		p, kind, fatal := recover(), place, false
		if p != nil {
			bad = true
			if sp, ok := p.(mesh.StorePanic); ok {
				kind, group, raw, p = sp.Kind, sp.Group, sp.Raw, sp.Value
			}
			if fp, ok := p.(foreignPanic); ok {
				raw, p = fp.raw, fp.value
			}
			fatal = lock && n.hold != nil && n.hold.Changing()
		}
		if fatal {
			noteForeign(n, place, group, kind, raw, p, true)
			foreignExit(1)
		}
		if lock {
			n.mu.Unlock()
		}
		if p != nil && !fatal {
			noteForeign(n, place, group, kind, raw, p, false)
		}
	}()
	if foreignTestHook != nil {
		foreignTestHook(place, raw)
	}
	work()
	return false
}
func (n *Node) applyResults(results []mesh.Result, from string, sources []string, raw []byte, now time.Time) (kept int) {
	for _, x := range results {
		if x.Status != "refused" && x.Record != nil {
			foreign(n, "offer/note", from, raw, true, func() {
				if x.Status == "kept" {
					kept++
					n.arrivedLocked(x.Record, from, now)
				}
				n.nameIssuer(x.Record, sources, from, now)
			})
		}
	}
	return kept
}
func foreignRecord(n *Node, place, group string, raw []byte, kind string) (r *wwap.Record, err error) {
	if foreign(n, place, group, raw, false, func() { r, err = wwap.ParseRecord(raw, kind) }) {
		err = wwap.Refuse(wwap.Malformed, "the record panicked its reader")
	}
	return
}
func foreignCheck(n *Node, place, group string, raw obj, kind string) (r *wwap.Record, err error) {
	var testRaw []byte
	if foreignTestHook != nil {
		testRaw, _ = wwap.Canonical(raw)
	}
	if foreign(n, place, group, testRaw, false, func() {
		defer func() {
			if p := recover(); p != nil {
				var b []byte
				func() {
					defer func() { _ = recover() }()
					b, _ = wwap.Canonical(raw)
				}()
				panic(foreignPanic{b, p})
			}
		}()
		r, err = wwap.CheckRecord(raw, kind)
	}) {
		err = wwap.Refuse(wwap.Malformed, "the record panicked its reader")
	}
	return
}
