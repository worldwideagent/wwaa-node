package mesh

import (
	"slices"
	"time"
)

// IntroduceCarrier adds addresses recovered for a remembered node. The carrier
// contributes no source: the node keeps the sources of its carrier key.
func (t *Table) IntroduceCarrier(p Peer, source string, now time.Time) bool {
	if !t.Now || p.ID == "" || p.ID == t.self || len(t.shortAt(p.At, true)) == 0 {
		return false
	}
	known := t.known(p.ID)
	if known != nil {
		if p.Region == nil {
			p.Region = copyRegion(known.Region)
		}
		source = ""
	}
	if old := t.named[p.ID]; old != nil {
		t.orderAddresses(p.ID, p.At, t.kind(old) != kindPerson)
		return true
	}
	sources := []string{}
	if known != nil {
		sources = slices.Clone(known.Sources)
	} else if source != "" {
		sources = []string{source}
	}
	if !t.admit(p, sources, kindNear, false, "", now) {
		if known == nil || !t.makeCarrierRoom(sources) || !t.admit(p, sources, kindNear, false, "", now) {
			return false
		}
	}
	t.orderAddresses(p.ID, p.At, true)
	return true
}

func (t *Table) makeCarrierRoom(sources []string) bool {
	first := sourcesOrNone(union(nil, sources))[0]
	same := t.paid[first] >= sourcePlaces
	for _, o := range slices.Backward(t.candidates) {
		if o.Named && t.known(o.ID) == nil && (!same || o.Payer == first) {
			t.dropCandidate(o)
			return true
		}
	}
	return false
}
