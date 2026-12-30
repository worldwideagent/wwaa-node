package mesh

import (
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Decision is an operator's choice about one subject (MSH-066). A zero
// Until has no end. Refuse false is an explicit decision to keep.
type Decision struct {
	Refuse bool
	Reason string
	Until  time.Time
}

// Choices belongs to one holder. The operator supplies the current decisions
// and the file names for pieces and tiles it agreed to store. Apply them again
// before serving after a restart. The holder does not publish the decisions.
type Choices struct {
	followed map[ListName]*followedList
	Local    map[RefusalSubject]Decision
	Files    map[string][]string // object name to the files it belongs to
}

// Only this information survives in the omission count. No body, signature,
// address or explanation is needed to answer a later question.
type omittedRecord struct {
	Name, Kind, Issuer, Slot string
	Keys                     []ListKey
	End                      time.Time
}

func description(it *item) omittedRecord {
	return omittedRecord{it.Name, it.Type, it.Issuer, it.Slot, it.Keys, it.Expires}
}

// subjects is ordered from the narrowest to the broadest decision. A refusal
// by issuer does not remove nodes, identities or revocations.
func (r omittedRecord) subjects(c *Choices) []RefusalSubject {
	keys := []RefusalSubject{{Object: r.Name}}
	for _, file := range c.Files[r.Name] {
		keys = append(keys, RefusalSubject{Object: file})
	}
	switch r.Kind {
	case "wwap.listing":
		id := strings.TrimPrefix(r.Slot, joinSpace([]string{r.Kind, r.Issuer})+" ")
		keys = append(keys, RefusalSubject{Issuer: r.Issuer, ListingID: id})
	case "wwap.held":
		if strings.HasPrefix(r.Slot, joinSpace([]string{r.Kind, r.Issuer, "file"})+" ") && len(r.Keys) > 0 {
			keys = append(keys, RefusalSubject{Object: r.Keys[0].Value})
		}
	case "wwap.feed", "wwap.notice":
	default:
		return keys
	}
	return append(keys, RefusalSubject{Issuer: r.Issuer})
}

func (c *Choices) explicit(keys []RefusalSubject, now time.Time) (Decision, bool) {
	for _, key := range keys {
		if d, ok := c.Local[key]; ok && (d.Until.IsZero() || now.Before(d.Until)) {
			return d, true
		}
	}
	return Decision{}, false
}

func (c *Choices) decision(r omittedRecord, now time.Time) Decision {
	return c.sources(r, now, nil)
}

// A local decision, even a broad one, comes before all followed lists.
func (c *Choices) sources(r omittedRecord, now time.Time, names map[ListName]bool) Decision {
	if c == nil {
		return Decision{}
	}
	return c.resolve(r.subjects(c), now, names)
}

func (c *Choices) resolve(keys []RefusalSubject, now time.Time, names map[ListName]bool) Decision {
	if d, ok := c.explicit(keys, now); ok {
		return d
	}
	d := Decision{}
	for name, list := range c.followed {
		if list.matches(keys, now) {
			d.Refuse = true
			if names == nil {
				break
			}
			names[name] = true
		}
	}
	return d
}

func copyFiles(in map[string][]string) map[string][]string {
	files := maps.Clone(in)
	for name, names := range files {
		files[name] = slices.Clone(names)
	}
	return files
}

// ApplyChoices takes newly refused records out of the holder, retaining their
// slot marks. Ending a refusal cannot bring a deleted record back. A fresh
// offer is needed. The caller serializes this with the other holder methods.
func (h *Holder) ApplyChoices(c Choices, now time.Time) error {
	if h.choices == nil {
		h.choices = &Choices{}
	}
	h.choices.Local, h.choices.Files = maps.Clone(c.Local), copyFiles(c.Files)
	return h.refreshChoices(now)
}

func (h *Holder) refreshChoices(now time.Time) error {
	h.pruneOmitted(now)
	for _, it := range h.items {
		r := description(it)
		if !h.choices.decision(r, now).Refuse {
			continue
		}
		if err := h.Drop(it.Name); err != nil {
			return err
		}
		if !it.Gone && it.Type != "" {
			h.rememberOmitted(r, now)
		}
	}
	return nil
}

// A question can arrive while the clock is in doubt. Ignore an expired
// omission in the reply, but leave deletion to Expire (MSH-031).
func (r omittedRecord) ended(now time.Time) bool {
	return !r.End.IsZero() && !now.Before(r.End)
}

// The record or the operator's decision may end first.
func (h *Holder) omissionDue(r omittedRecord, now, next time.Time) time.Time {
	if !r.End.IsZero() && r.End.Before(next) {
		next = r.End
	}
	if until := h.choices.decision(r, now).Until; !until.IsZero() && until.Before(next) {
		next = until
	}
	return next
}

func (h *Holder) pruneOmitted(now time.Time) {
	for name, r := range h.omitted {
		if r.ended(now) || !h.choices.decision(r, now).Refuse {
			h.forgetOmitted(name)
		}
	}
}

// MSH-066 permits an undercount. Never retain more than 1,024 refused
// records under a key. The holder's normal mark budget bounds the whole set.
func (h *Holder) rememberOmitted(r omittedRecord, now time.Time) {
	if len(r.Keys) == 0 || r.ended(now) {
		return
	}
	if h.omitted == nil {
		h.omitted = make(map[string]omittedRecord)
		h.omittedCount = map[ListKey]int{}
	}
	if _, known := h.omitted[r.Name]; known {
		return
	}
	if len(h.omitted) >= h.Limits.Marks {
		return
	}
	for _, key := range r.Keys {
		if h.omittedCount[key] >= 1024 {
			return
		}
	}
	h.omitted[r.Name] = r
	h.due = h.omissionDue(r, now, h.due)
	for _, key := range r.Keys {
		h.omittedCount[key]++
	}
}

func (h *Holder) forgetOmitted(name string) {
	for _, key := range h.omitted[name].Keys {
		h.omittedCount[key]--
		if h.omittedCount[key] == 0 {
			delete(h.omittedCount, key)
		}
	}
	delete(h.omitted, name)
}

// verifyRefused never stores the offered content. Unverified records cannot
// raise marks or contribute to left-out/1. A withdrawal raises only its mark.
func (b *batch) verifyRefused(r *wwap.Record, it *item) error {
	h, now := b.h, b.now
	if h.mayCheck(b.group, r.Obj["withdrawn"] == true, now) != nil {
		return nil
	}
	defer b.charge(issuerOf(r))
	if _, err := b.verify(r); err != nil {
		return nil
	}
	if it.Slot != "" {
		mark := h.MarkOf(it.Slot, now)
		state := mark.Compare(it.Revision, it.Name)
		if state == "older" {
			return nil
		}
		if state != "same" {
			if mark == nil && len(h.marks) >= h.Limits.Marks {
				return wwap.Refuse(wwap.Busy, "no room for a refusal mark")
			}
			update := &change{}
			b.replace(it, update, state)
			if err := h.commit(update, nil, false); err != nil {
				return wwap.Refuse(wwap.Busy, "cannot record a refusal mark")
			}
		}
	}
	if !it.Gone {
		h.rememberOmitted(description(it), now)
	}
	return nil
}

func (h *Holder) leftOut(w *wanted, now time.Time) map[string]any {
	if w.region == nil || len(h.omitted) == 0 {
		return nil
	}
	count := 0
	names := map[ListName]bool{}
	for _, r := range h.omitted {
		if r.ended(now) || len(w.types) > 0 && !slices.Contains(w.types, r.Kind) {
			continue
		}
		for _, k := range r.Keys {
			if w.region.Contains(OfKey(k.Key())) {
				if d := h.choices.sources(r, now, names); d.Refuse && d.Reason != "child-abuse" {
					count++
				}
				break
			}
		}
	}
	if count == 0 {
		return nil
	}
	return map[string]any{"count": strconv.Itoa(count), "lists": listSources(names)}
}

// GetAt distinguishes an operator refusal from a missing object. A
// confidential refusal is indistinguishable from absence (MSH-066).
func (h *Holder) GetAt(name string, now time.Time) ([]byte, error) {
	h.tick(now)
	r := h.omitted[name]
	if r.ended(now) {
		r = omittedRecord{}
	}
	r.Name = name
	if d := h.choices.decision(r, now); d.Refuse {
		if d.Reason == "child-abuse" {
			return nil, wwap.Refuse(wwap.NotHeld, "object not held")
		}
		return nil, wwap.Refuse(wwap.NotWanted, "object refused")
	}
	if raw, ok := h.Get(name); ok {
		return raw, nil
	}
	return nil, wwap.Refuse(wwap.NotHeld, "object not held")
}

// WantsObject is the decision before accepting file bytes (MSH-021).
func (c *Choices) WantsObject(name string, now time.Time) bool {
	return c == nil || len(c.Files[name]) > 0 && !c.decision(omittedRecord{Name: name}, now).Refuse
}
