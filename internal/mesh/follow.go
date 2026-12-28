package mesh

import (
	"cmp"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// ListName identifies the listing chosen by this operator, across revisions.
type ListName struct{ Issuer, ListingID string }

type followedList struct {
	revision int64
	digest   string
	classes  []string
	until    map[RefusalSubject]time.Time
}

func (l *followedList) matches(keys []RefusalSubject, now time.Time) bool {
	for _, key := range keys {
		if now.Before(l.until[key]) {
			return true
		}
	}
	return false
}

// ListImpact is the preview for the operator (MSH-070). Ask leaves the
// previous selection in force. Agree only after showing the preview.
type ListImpact struct {
	Summary              string
	Entries, WouldRefuse int
	Ask                  bool
}

// ReviewList compares a complete file locally. The caller checks the issuer,
// signature and current listing before calling. An absent class selection
// keeps the current selection, or all classes for a new subscription. A
// non-nil selection takes effect only with the operator's agreement.
func (h *Holder) ReviewList(listing map[string]any, raw []byte, classes []string, agree bool, now time.Time) (ListImpact, error) {
	r, err := wwap.CheckRecord(listing, "wwap.listing")
	if err != nil {
		return ListImpact{}, err
	}
	if err = CheckPeriod(r, now); err != nil {
		return ListImpact{}, err
	}
	// A withdrawal ends the current entries without fetching any file.
	// Its listing need not carry the extension, summary or contact.
	var entries []RefusalEntry
	if r.Obj["withdrawn"] != true {
		entries, err = readEntries(r, raw)
		if err != nil {
			return ListImpact{}, err
		}
	}
	name := ListName{r.Str("issuer"), r.Str("listing_id")}
	var previous *followedList
	if h.choices != nil {
		previous = h.choices.followed[name]
	}
	revision := RevisionOf(r)
	if previous != nil && (revision < previous.revision || revision == previous.revision && r.Digest() != previous.digest) {
		return ListImpact{}, wwap.Refuse(wwap.NotCurrent, "list is older or contradicts its revision")
	}
	if previous != nil && (!agree || classes == nil) {
		classes = previous.classes
	}
	next := &followedList{revision: revision, digest: r.Digest(), classes: slices.Clone(classes), until: map[RefusalSubject]time.Time{}}
	expiry := r.Time("expires_at")
	for _, entry := range entries {
		if classes != nil && !slices.Contains(classes, entry.Class) {
			continue
		}
		end := entry.Until
		if expiry.Before(end) {
			end = expiry
		}
		if end.After(next.until[entry.About]) {
			next.until[entry.About] = end
		}
	}
	result := ListImpact{Summary: r.Str("summary"), Entries: len(entries)}
	c := h.choices
	if c == nil {
		c = &Choices{}
	}
	total := 0
	for _, it := range h.items {
		if it.Type == "" || !it.returns(now) {
			continue
		}
		total++
		keys := description(it).subjects(c)
		if _, local := c.explicit(keys, now); !local && next.matches(keys, now) {
			result.WouldRefuse++
		}
	}
	if !agree && (previous == nil || result.WouldRefuse > 16 && result.WouldRefuse*20 > total) {
		result.Ask = true
		return result, nil
	}
	if c.followed == nil {
		c.followed = map[ListName]*followedList{}
	}
	c.followed[name] = next
	h.choices = c
	return result, h.refreshChoices(now)
}

// LeaveList removes only refusals that depend on this list alone. It does
// not fetch, restore or otherwise disclose the names of missing records.
func (h *Holder) LeaveList(name ListName, now time.Time) error {
	if h.choices == nil {
		return nil
	}
	delete(h.choices.followed, name)
	return h.refreshChoices(now)
}

func listSources(names map[ListName]bool) []any {
	all := make([]ListName, 0, len(names))
	for n := range names {
		all = append(all, n)
	}
	slices.SortFunc(all, func(a, b ListName) int {
		return cmp.Or(cmp.Compare(a.Issuer, b.Issuer), cmp.Compare(a.ListingID, b.ListingID))
	})
	all = all[:min(len(all), 8)]
	out := make([]any, 0, len(all))
	for _, key := range all {
		out = append(out, map[string]any{"issuer": key.Issuer, "listing_id": key.ListingID})
	}
	return out
}
