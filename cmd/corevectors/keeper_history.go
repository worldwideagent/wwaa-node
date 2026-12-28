package main

import (
	"fmt"
	"maps"
	"slices"

	w "github.com/worldwideagent/wwaa-node/internal/wwap"
)

// WIR-053 exercises one shared note and independent copies of a keeper.
// Replay the short histories on copy or rollback so no two books share live
// entries. This is an in-memory exercise of the commit order.
type keeperChange struct {
	step, reply   M
	acceptance    string
	storedReceipt string
}

type keeperCopy struct {
	book    *w.Keeper
	log     []keeperChange
	noted   int // length of the last history this copy committed
	stopped bool
	crashed bool
	reads   []M // questions consume nonces even though they do not change receipts
}

func (c *keeperCopy) recorded(digest string) M {
	for i := len(c.log) - 1; i >= 0; i-- {
		if c.log[i].acceptance == digest {
			return c.log[i].reply
		}
	}
	return nil
}

type keeperNote struct {
	number int
	digest string
}

func (c *keeperCopy) note(n int) keeperNote {
	if n == 0 {
		return keeperNote{}
	}
	last := c.log[n-1]
	step := maps.Clone(last.step)
	delete(step, "copy") // routing label, not part of the decision
	return keeperNote{n, w.RawDigest(must(w.Canonical(M{"change": step, "result": last.reply})))}
}

func keeperHistory(e env, c M, newBook func() *w.Keeper, run func(*w.Keeper, M) M, draft bool) any {
	copies := map[string]*keeperCopy{"first": {book: newBook()}}
	note := keeperNote{}
	busy := M{"error": w.Busy}
	replay := func(b *keeperCopy) {
		b.book = newBook()
		for _, change := range b.log {
			run(b.book, change.step)
		}
		for _, read := range b.reads {
			run(b.book, read)
		}
	}
	stop := func(b *keeperCopy) M {
		b.stopped = true
		b.log = b.log[:b.noted]
		replay(b)
		return busy
	}
	return steps(c, func(st M) any {
		name := s(st["copy"])
		if name == "" {
			name = "first"
		}
		b := copies[name]
		if b == nil {
			panic("unknown keeper copy " + name)
		}
		if b.crashed && st["do"] != "start" {
			return busy
		}
		count := func() M { return M{"operations": int64(b.book.Count())} }
		switch st["do"] {
		case "copy":
			dst := s(st["as"])
			if dst == "" || copies[dst] != nil {
				panic("invalid keeper copy name")
			}
			other := *b
			other.log = slices.Clone(b.log)
			other.reads = slices.Clone(b.reads)
			replay(&other)
			copies[dst] = &other
			return M{"copies": int64(len(copies))}
		case "lose_note":
			note = keeperNote{number: -1}
			return count()
		case "crash":
			// The previous change reached the book but not the note.
			if b.noted == 0 || b.note(b.noted) != note {
				panic("no last change to interrupt")
			}
			b.crashed = true
			b.noted--
			note = b.note(b.noted)
			return count()
		case "start":
			b.crashed = false
			if note.number < 0 || note.number > len(b.log) || b.note(note.number) != note {
				return stop(b)
			}
			b.noted = len(b.log)
			note = b.note(b.noted)
			b.stopped = false
			return count()
		case "sign_again":
			if !draft {
				panic("keeper action sign_again is not implemented")
			}
			return b.signReceipt(e, st)
		case "lookup", "open_operations":
			if b.stopped && st["do"] == "open_operations" {
				return busy
			}
			result := run(b.book, st)
			b.reads = append(b.reads, st)
			if b.stopped && result["error"] == w.OperationNotFound {
				return busy
			}
			// WIR-054 treats a provider lookup as a close after the deadline.
			// Route it through the normal change log, so a competing copy
			// can still prevent the release.
			if !draft || b.stopped || st["do"] != "lookup" || !providerQuestion(e, st, result) {
				return result
			}
			st = maps.Clone(st)
			st["do"] = "close"
		case "reserve", "charge", "close", "pause":
		default:
			panic(fmt.Sprintf("keeper action %v is not implemented", st["do"]))
		}
		var digest string
		if st["do"] != "pause" {
			a, ok := e.recs[s(st["acceptance"])].(M)
			if !ok {
				panic(fmt.Sprintf("%s requires an acceptance", st["do"]))
			}
			digest = must(w.RecordDigest(a))
		}
		prior := b.recorded(digest)
		if b.stopped {
			if st["do"] == "close" && prior != nil {
				return prior
			}
			return busy
		}
		if draft && st["do"] == "reserve" && prior["state"] == "refused" {
			return prior
		}
		r := run(b.book, st)
		if r["error"] != nil || (digest != "" && w.Equal(prior, r)) {
			return r
		}
		change := keeperChange{step: st, reply: r, acceptance: digest}
		if draft && st["stored"] != nil && !change.storeReceipt(e, b.book.Identity, strs(c["quotes"])) {
			replay(b)
			return M{"error": w.BindingMismatch}
		}
		// Compare and replace before replying. Roll back a losing writer.
		if note != b.note(b.noted) {
			return stop(b)
		}
		b.log = append(b.log, change)
		b.noted = len(b.log)
		note = b.note(b.noted)
		return r
	})
}
