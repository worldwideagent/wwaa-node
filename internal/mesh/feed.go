package mesh

import (
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// FeedHead is what a reader keeps of a verified wwap.feed record.
type FeedHead struct {
	Name      string
	Revision  uint64
	Count     uint64
	Root      string
	Withdrawn bool
	Expires   time.Time
	Record    map[string]any // as proof
}

// Feed is the state of a reader of one list of notices. JSON is its durable form.
type Feed struct { // MSH-013
	Issuer, ID string
	Head       *FeedHead   // the last head that continued the one before it
	Applied    uint64      // every notice below this position was applied durably
	Fault      []*FeedHead // two heads of which one does not continue the other. Final
	Twins      []*FeedHead // two heads with one revision, until a higher one comes
	Missing    []uint64    // positions below Head.Count that nobody could give
}

// Reasons why notices can be missing.
const (
	FeedNoHead    = "no head"
	FeedFault     = "a head does not continue an earlier one"
	FeedTwins     = "two heads with one revision"
	FeedWithdrawn = "the feed was withdrawn"
	FeedExpired   = "the newest head has expired"
	FeedMissing   = "a notice cannot be fetched"
	FeedBehind    = "notices are not applied yet"
)

// NewFeed starts a reader that has applied nothing.
func NewFeed(issuer, id string) *Feed { return &Feed{Issuer: issuer, ID: id} }

// Earlier gives the heads that a new one has to continue: the present head, or both
// heads while two have one revision.
func (f *Feed) Earlier() []*FeedHead {
	switch {
	case len(f.Twins) > 0:
		return f.Twins
	case f.Head != nil:
		return []*FeedHead{f.Head}
	}
	return nil
}

// Offer takes a new head whose signature the caller has verified. paths has for each
// head of Earlier the path of its last position in the new list. It is needed only
// where the new list is longer. A BINDING_MISMATCH says that a path proves nothing.
// The reader then asks somebody else and stays where it was.
func (f *Feed) Offer(r *wwap.Record, paths [][]byte, now time.Time) error { // MSH-013
	h, err := f.headOf(r, now)
	if err != nil {
		return err
	}
	if len(f.Fault) > 0 {
		return carryErr(wwap.NotCurrent, "this feed is not used any more: %s", FeedFault)
	}
	switch old := f.Head; {
	case old == nil:
		f.Head = h
		return nil
	case h.Name == old.Name:
		return nil
	case h.Revision < old.Revision: // MSH-006
		return carryErr(wwap.NotCurrent, "revision %d, the mark is %d", h.Revision, old.Revision)
	case h.Revision == old.Revision:
		f.twin(h, paths)
		return carryErr(wwap.NotCurrent, "two heads with the revision %d", h.Revision)
	}
	for i, old := range f.Earlier() {
		same, err := old.continuedBy(h, pathAt(paths, i))
		if err != nil {
			return err
		}
		if !same {
			f.Fault = []*FeedHead{old, h}
			return nil // no error of this message: State shows the fault
		}
	}
	f.Head, f.Twins, f.Missing = h, nil, nil // the next round asks for every position again
	return nil
}

// twin keeps a second head with the revision of the present one. Both are kept and
// neither is used until a higher revision comes (MSH-006). When their lists exclude
// each other no later head can continue both, and the fault is final (MSH-013).
func (f *Feed) twin(h *FeedHead, paths [][]byte) {
	old := f.Head
	if h.Count >= old.Count {
		if same, err := old.continuedBy(h, pathAt(paths, 0)); err == nil && !same {
			f.Fault = []*FeedHead{old, h}
			return
		}
	}
	if len(f.Twins) == 0 {
		f.Twins = []*FeedHead{old, h}
	}
}

func pathAt(paths [][]byte, i int) []byte {
	if i < len(paths) {
		return paths[i]
	}
	return nil
}

func (f *Feed) headOf(r *wwap.Record, now time.Time) (*FeedHead, error) {
	if r.Type != "wwap.feed" || r.Str("issuer") != f.Issuer || r.Str("feed_id") != f.ID {
		return nil, carryErr(wwap.BindingMismatch, "the head of another feed")
	}
	// A head whose period has ended is still the newest one. State then warns.
	if err := wwap.CheckNow(r, now); err != nil && now.Before(r.Time("expires_at")) {
		return nil, err
	}
	h := &FeedHead{Name: r.Digest(), Root: r.Str("root"), Expires: r.Time("expires_at"), Record: r.Obj}
	h.Withdrawn, _ = r.Obj["withdrawn"].(bool)
	var err error
	if h.Revision, err = counterOf(r.Obj["revision"]); err != nil {
		return nil, err
	}
	h.Count, err = counterOf(r.Obj["count"])
	return h, err
}

// continuedBy tells whether the list of a later head begins with the list of h.
func (h *FeedHead) continuedBy(next *FeedHead, tiles []byte) (bool, error) { // MSH-004, MSH-013
	if next.Count < h.Count { // the list only grows
		return false, nil
	}
	if next.Count == h.Count {
		return next.Root == h.Root, nil
	}
	root, err := EarlierRoot(h.Count, next.Count, tiles, next.Root)
	return root == h.Root, err
}

// Need gives the positions that the reader has to fetch next, from included and to
// excluded. There are none while no head can be used.
func (f *Feed) Need() (from, to uint64) { // MSH-006, MSH-013
	if f.Head == nil || len(f.Fault)+len(f.Twins) > 0 || f.Head.Count < f.Applied {
		return f.Applied, f.Applied
	}
	return f.Applied, f.Head.Count
}

// Belongs checks that a notice stands at a needed position. name is the digest of the
// notice, and tiles is its path under the root of the head. When a position before it
// cannot be fetched, the reader obeys the notice at once and applies it again later,
// so that one missing notice does not hide those behind it.
func (f *Feed) Belongs(name string, index uint64, tiles []byte) error { // MSH-013
	if from, to := f.Need(); index < from || index >= to {
		return carryErr(wwap.BindingMismatch, "position %d, needed are %d to %d", index, from, to)
	}
	return CheckPath(name, index, f.Head.Count, tiles, f.Head.Root)
}

// Apply records that the notice at the next position was applied durably.
func (f *Feed) Apply(name string, index uint64, tiles []byte) error { // MSH-013
	if index != f.Applied {
		return carryErr(wwap.BindingMismatch, "position %d, the next one is %d", index, f.Applied)
	}
	if err := f.Belongs(name, index, tiles); err != nil {
		return err
	}
	f.Applied++
	f.Missing = slices.DeleteFunc(f.Missing, func(i uint64) bool { return i < f.Applied })
	return nil
}

// Unfetched says that nobody could give the notice at this position.
func (f *Feed) Unfetched(index uint64) { // MSH-013
	if from, to := f.Need(); from <= index && index < to && !slices.Contains(f.Missing, index) {
		f.Missing = append(f.Missing, index)
	}
}

// State gives "" when the reader has every notice that a current head names, and
// otherwise why notices can be missing. The software then shows this and marks the
// works concerned for review.
func (f *Feed) State(now time.Time) string { // MSH-013
	switch {
	case len(f.Fault) > 0:
		return FeedFault
	case f.Head == nil:
		return FeedNoHead
	case len(f.Twins) > 0:
		return FeedTwins
	case f.Head.Withdrawn:
		return FeedWithdrawn
	case !now.Before(f.Head.Expires):
		return FeedExpired
	case len(f.Missing) > 0:
		return FeedMissing
	case f.Applied < f.Head.Count:
		return FeedBehind
	}
	return ""
}

// HeldNotices is the number of the newest notices that a holder of a feed keeps.
const HeldNotices = 1024 // MSH-013

// FeedRange gives the positions of the notices that a holder of this feed keeps.
func FeedRange(count uint64) (from, to uint64) {
	return count - min(count, HeldNotices), count
}
