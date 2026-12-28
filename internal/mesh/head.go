package mesh

import (
	"cmp"
	"slices"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// headMaxLoose is the number of unconnected checkpoints for one book, MSH-065.
const (
	headMaxLoose = 16
	headMaxTurns = shelfMost // bounded valid turns remembered for equivocation checks
)

// Checkpoint is what a holder compares of a covered wwap.checkpoint record.
type Checkpoint struct {
	Name     string
	Term     uint64
	Epoch    uint64
	Size     uint64 // entries in the history
	Root     string // over the entries in order
	IssuedAt time.Time
	Seen     time.Time // first offer, for the 24-hour warning; zero in older files
	Group    string    // address group that brought it
}

// later is the order of LDG-047 for two checkpoints.
func (c *Checkpoint) later(d *Checkpoint) bool {
	return cmp.Or(cmp.Compare(c.Term, d.Term), cmp.Compare(c.Epoch, d.Epoch), cmp.Compare(c.Size, d.Size), c.IssuedAt.Compare(d.IssuedAt)) > 0
}

// TileSource gives a tile by name, or false when this holder does not have it.
type TileSource func(name string) ([]byte, bool)

// Relation of two histories.
type Relation int

const (
	HistoryOpen      Relation = iota // a tile is missing
	HistorySame                      // one history
	HistoryContinued                 // the second continues the first
	HistoryContinues                 // the first continues the second
	HistoryConflict                  // neither continues the other
)

// Compare finds the relation of two histories from tiles. When it is HistoryOpen, missing
// is the name of the next tile to fetch, beginning with the root.
func Compare(a, b *Checkpoint, tiles TileSource) (rel Relation, missing string) { // MSH-065
	if a.Size > b.Size {
		rel, missing = Compare(b, a, tiles)
		if rel == HistoryContinued {
			rel = HistoryContinues
		}
		return rel, missing
	}
	if a.Size == b.Size {
		if a.Root == b.Root {
			return HistorySame, ""
		}
		return HistoryConflict, ""
	}
	path, ok := []byte(nil), true
	if a.Size > 0 {
		if path, missing, ok = PathFromTiles(a.Size-1, b.Size, b.Root, tiles); !ok {
			if missing == "" {
				return HistoryConflict, "" // a tile of the wrong length cannot belong to this history.
			}
			return HistoryOpen, missing
		}
	}
	root, err := EarlierRoot(a.Size, b.Size, path, b.Root)
	switch {
	case err != nil:
		return HistoryOpen, ""
	case root == a.Root:
		return HistoryContinued, ""
	}
	return HistoryConflict, ""
}

// PathFromTiles collects the path of a position from the root down. Each tile is
// checked against its name and against the size that count gives, so the depth never
// comes from the data. missing is the first tile that is not there. It is "" when a
// tile is there and cannot belong to a list of this length.
func PathFromTiles(index, count uint64, root string, tiles TileSource) (path []byte, missing string, ok bool) { // MSH-004, MSH-065
	var groups, counts []uint64
	for n, i := count, index; ; {
		groups, counts = append(groups, i), append(counts, n)
		if n <= tileNames {
			break
		}
		n, i = tilesFor(n), i/tileNames
	}
	name := root
	for level := len(groups) - 1; level >= 0; level-- {
		tile, have := tiles(name)
		if !have || wwap.RawDigest(tile) != name {
			return nil, name, false
		}
		size := min(tileNames, counts[level]-groups[level]/tileNames*tileNames) * nameBytes
		if uint64(len(tile)) != size {
			return nil, "", false
		}
		path = append(slices.Clone(tile), path...)
		place := groups[level] % tileNames * nameBytes
		name = textOf(tile[place : place+nameBytes])
	}
	return path, "", true
}

// ComparisonTiles gives those tiles of the comparison of two histories that somebody
// has. Whoever offers or reports a checkpoint sends them as objects.
func ComparisonTiles(a, b *Checkpoint, tiles TileSource) (out [][]byte) { // MSH-065
	if a.Size > b.Size {
		a, b = b, a
	}
	if a.Size == 0 || a.Size == b.Size {
		return nil // no tile is needed
	}
	PathFromTiles(a.Size-1, b.Size, b.Root, func(name string) ([]byte, bool) {
		tile, ok := tiles(name)
		if ok && wwap.RawDigest(tile) == name {
			out = append(out, tile)
		}
		return tile, ok
	})
	return out
}

// Newest is the checkpoint that a reader goes on with: the highest term, then epoch,
// then size. It is nil when nothing is listed. A reader that got a contradiction from
// two holders shows both instead (Compare).
func Newest(listed []*Checkpoint) *Checkpoint { // MSH-044, LDG-026
	var best *Checkpoint
	for _, c := range listed {
		if best == nil || c.later(best) {
			best = c
		}
	}
	return best
}

// Heads are the covered checkpoints that a holder lists for one book. JSON is the
// durable form.
type Heads struct { // MSH-065
	Main         *Checkpoint            // the newest one that is connected with what was there before
	Loose        []*Checkpoint          // nobody has shown yet how these are connected with the others
	Fault        []string               // names of two records that prove a fault, LDG-024
	Rescues      map[uint64]*Checkpoint // ended term to the new book record and its starting history
	Term         uint64                 // highest term whose beginning is known
	FaultTerm    uint64                 // term of the proven fault
	FaultEnded   bool                   // that term had already ended when the fault was proven
	Turn         *Checkpoint            // newest valid turn, kept separately from Listed
	EarlierTurns []*Checkpoint          // earlier term/epoch pairs, at most headMaxTurns with Turn
	Refused      []*Checkpoint          // at most headMaxLoose, for the 24-hour warning
}

// Listed gives every checkpoint that the holder returns.
func (h *Heads) Listed() []*Checkpoint {
	if h.Main == nil {
		return nil
	}
	return append([]*Checkpoint{h.Main}, h.Loose...)
}

// noteFault attributes a contradiction to the earlier term. Only an ordinary
// change allows later terms to continue (LDG-024, MSH-065).
func (h *Heads) noteFault(a, b *Checkpoint) {
	h.Fault = []string{a.Name, b.Name}
	h.FaultTerm = min(a.Term, b.Term)
	h.FaultEnded = h.FaultTerm < h.Term && h.Rescues[h.FaultTerm] == nil
}

// Offer takes a covered checkpoint whose signatures the caller has verified. tiles
// also knows the objects that came with it. dropped names the checkpoints whose
// place it took. known is the listed checkpoint that makes a refusal, or "".
// Refusals are BOOK_CONFLICT, NOT_CURRENT and BUSY. An offer that proves a fault
// is kept, and the fault shows in h.Fault.
func (h *Heads) Offer(c *Checkpoint, tiles TileSource) (dropped []string, known string, err error) { // MSH-065
	for _, x := range h.Listed() {
		if x.Name == c.Name {
			return nil, x.Name, nil
		}
	}
	if len(h.Fault) > 0 && (!h.FaultEnded || c.Term <= h.FaultTerm) {
		return nil, h.Fault[0], carryErr(wwap.BookConflict, "a fault of this book is proven")
	}
	h.Term = max(h.Term, c.Term)
	// A later checkpoint may continue this one even when this one
	// proves that the rescue left out entries. Check that before dropping it.
	if conflict, _ := h.againstRescue(c, tiles); conflict {
		if h.Main == nil {
			h.Main = c
		} else {
			h.Loose = append(h.Loose, c)
		}
		return nil, "", nil
	}
	if h.Main == nil {
		h.Main = c
		return nil, "", nil
	}
	var older []*Checkpoint
	var newer *Checkpoint
	for _, x := range h.Listed() {
		switch rel, _ := Compare(x, c, tiles); {
		case rel == HistoryConflict && h.FaultEnded && x != h.Main && x.Term <= h.FaultTerm && c.Term > h.FaultTerm:
			// The old unconnected history must not freeze a later term (LDG-024).
			continue
		case rel == HistoryConflict: // kept beyond the limits, because it is no open question
			h.Loose = append(h.Loose, c)
			h.noteFault(x, c)
			return nil, "", nil
		case rel == HistoryContinued || rel == HistorySame && c.later(x):
			older = append(older, x)
		case rel == HistoryContinues || rel == HistorySame:
			newer = x
		}
	}
	if newer != nil {
		return nil, newer.Name, carryErr(wwap.NotCurrent, "a listed checkpoint continues this one")
	}
	if len(older) == 0 {
		return nil, "", h.addLoose(c)
	}
	dropped = h.replace(older, c)
	h.clearRefused(tiles)
	return dropped, "", nil
}

func (h *Heads) addLoose(c *Checkpoint) error {
	if len(h.Loose) >= headMaxLoose {
		return h.refuse(c, "%d unconnected checkpoints of this book", len(h.Loose))
	}
	for _, x := range h.Loose {
		if x.Group == c.Group {
			return h.refuse(c, "an unconnected checkpoint from this address group")
		}
	}
	h.Loose = append(h.Loose, c)
	h.Refused = slices.DeleteFunc(h.Refused, func(x *Checkpoint) bool { return x.Name == c.Name })
	return nil
}

func (h *Heads) refuse(c *Checkpoint, format string, args ...any) error {
	if !slices.ContainsFunc(h.Refused, func(x *Checkpoint) bool { return x.Name == c.Name }) {
		if len(h.Refused) >= headMaxLoose {
			h.Refused = h.Refused[1:]
		}
		h.Refused = append(h.Refused, c)
	}
	return carryErr(wwap.Busy, format, args...)
}

// BeginTerm records that a later term is known to have begun (LDG-024).
func (h *Heads) BeginTerm(term uint64) { h.Term = max(h.Term, term) }

// BeginRescue records a verified rescue of the preceding term. Pass the
// certified start separately because a rescue completing an agreed change
// keeps that change's original book record, with no rescue field (LDG-060).
func (h *Heads) BeginRescue(book *BookPaper, size uint64, root string, tiles TileSource) error {
	if book == nil || book.Type != "wwap.book" || book.Term == 0 || book.Name == "" || wwap.CheckDigestText(root) != nil || size == 0 && root != Root(nil) {
		return carryErr(wwap.BindingMismatch, "expected a rescue record and its starting history")
	}
	if r := book.Rescue; r != nil && (size != r.Size || root != r.Root) {
		return carryErr(wwap.BindingMismatch, "the rescue starts at another history")
	}
	ended := book.Term - 1
	if h.Rescues == nil {
		h.Rescues = map[uint64]*Checkpoint{}
	}
	from := &Checkpoint{Name: book.Name, Term: ended, Size: size, Root: root}
	if first := h.Rescues[ended]; first != nil {
		if first.Name != book.Name {
			if len(h.Fault) == 0 || h.FaultEnded {
				h.noteFault(first, from)
			}
			return nil
		}
		if first.Size != size || first.Root != root {
			return carryErr(wwap.BindingMismatch, "another start for the same rescue")
		}
	} else {
		h.Rescues[ended] = from
	}
	h.BeginTerm(book.Term)
	if h.FaultTerm == ended {
		h.FaultEnded = false
	}
	// Keep the first proof. Recheck handles ordinary replacements separately
	// so the caller can account for every name that the holder drops.
	if len(h.Fault) > 0 && !h.FaultEnded {
		return nil
	}
	for _, c := range h.Listed() {
		if conflict, _ := h.againstRescue(c, tiles); conflict {
			break
		}
	}
	return nil
}

// againstRescue compares a covered checkpoint with the history used for
// rescue. A longer one proves a fault immediately, even without tiles.
func (h *Heads) againstRescue(c *Checkpoint, tiles TileSource) (bool, string) {
	from := h.Rescues[c.Term]
	if from == nil {
		return false, ""
	}
	if c.Size <= from.Size {
		if relation, missing := Compare(c, from, tiles); relation != HistoryConflict {
			return false, missing
		}
	}
	h.noteFault(c, from)
	return true, ""
}

// OfferTurn checks a valid turn without adding it to the checkpoint list.
func (h *Heads) OfferTurn(c *Checkpoint) error {
	if len(h.Fault) > 0 && (!h.FaultEnded || c.Term <= h.FaultTerm) {
		return carryErr(wwap.BookConflict, "a fault of this book is proven")
	}
	h.Term = max(h.Term, c.Term)
	for _, old := range slices.Concat(h.EarlierTurns, []*Checkpoint{h.Turn}) {
		if old == nil || old.Term != c.Term || old.Epoch != c.Epoch {
			continue
		}
		if old.Name != c.Name { // LDG-024: two valid turns for one term and epoch
			h.noteFault(old, c)
			h.EarlierTurns = append(h.EarlierTurns, c) // both are shown
		}
		return nil
	}
	if h.Turn == nil || c.Term > h.Turn.Term || c.Term == h.Turn.Term && c.Epoch > h.Turn.Epoch {
		if h.Turn != nil {
			h.EarlierTurns = append(h.EarlierTurns, h.Turn)
		}
		h.Turn = c
	} else {
		h.EarlierTurns = append(h.EarlierTurns, c)
	}
	free := slices.DeleteFunc(slices.Clone(h.EarlierTurns), func(x *Checkpoint) bool { return slices.Contains(h.Fault, x.Name) })
	if len(h.EarlierTurns) >= headMaxTurns && len(free) > 0 { // the oldest one goes, so that a long-lived book goes on
		oldest := slices.MinFunc(free, earlierTurn)
		h.EarlierTurns = slices.DeleteFunc(h.EarlierTurns, func(x *Checkpoint) bool { return x == oldest })
	}
	return nil
}

// Hidden tells whether 24 hours passed without the tiles that connect a checkpoint.
// A nil checkpoint asks about the whole book (MSH-065).
func (h *Heads) Hidden(c *Checkpoint, now time.Time) bool {
	old := func(x *Checkpoint) bool {
		return c == nil || x.Name == c.Name
	}
	for _, x := range slices.Concat(h.Loose, h.Refused) {
		since := x.Seen
		if since.IsZero() {
			since = x.IssuedAt
		}
		if old(x) && !since.IsZero() && !now.Before(since.Add(24*time.Hour)) {
			return true
		}
	}
	return false
}

// replace puts c in the place of the checkpoints whose history it continues. When
// Main is not among them, c stays unconnected.
func (h *Heads) replace(older []*Checkpoint, c *Checkpoint) (dropped []string) {
	proof := func(x *Checkpoint) bool {
		return h.FaultEnded && x.Term <= h.FaultTerm && slices.Contains(h.Fault, x.Name)
	}
	for _, x := range older {
		if !proof(x) { // LDG-024 keeps what comes from the ended term
			dropped = append(dropped, x.Name)
		}
	}
	h.Loose = slices.DeleteFunc(h.Loose, func(x *Checkpoint) bool {
		return slices.Contains(older, x) && !proof(x)
	})
	if slices.Contains(older, h.Main) {
		if proof(h.Main) {
			h.Loose = append(h.Loose, h.Main)
		}
		h.Main = c
	} else {
		h.Loose = append(h.Loose, c)
	}
	return dropped
}

// clearRefused ends the warning when Main now covers a refused history (MSH-065).
func (h *Heads) clearRefused(tiles TileSource) {
	h.Refused = slices.DeleteFunc(h.Refused, func(x *Checkpoint) bool {
		rel, _ := Compare(x, h.Main, tiles)
		return rel == HistorySame || rel == HistoryContinued
	})
}

func earlierTurn(a, b *Checkpoint) int {
	return cmp.Or(cmp.Compare(a.Term, b.Term), cmp.Compare(a.Epoch, b.Epoch))
}

// Recheck compares all listed checkpoints again, after a missing tile arrived.
// wanted names the tiles that a holder can fetch next as background work.
func (h *Heads) Recheck(tiles TileSource) (dropped, wanted []string) { // MSH-065
	if len(h.Fault) > 0 && !h.FaultEnded {
		return nil, nil
	}
again:
	all := h.Listed()
	wanted = nil
	for _, head := range all {
		conflict, missing := h.againstRescue(head, tiles)
		if conflict {
			return dropped, nil
		}
		if missing != "" && !slices.Contains(wanted, missing) {
			wanted = append(wanted, missing)
		}
	}
	for i, a := range all {
		for _, b := range all[i+1:] {
			rel, missing := Compare(a, b, tiles)
			switch {
			case rel == HistoryConflict && h.FaultEnded && max(a.Term, b.Term) <= h.FaultTerm:
				continue // this fault is already recorded
			case rel == HistoryConflict && h.FaultEnded && min(a.Term, b.Term) <= h.FaultTerm && a != h.Main && b != h.Main:
				continue // an old unconnected history stops no later term (LDG-024)
			case rel == HistoryConflict:
				h.noteFault(a, b)
				return dropped, nil
			case rel == HistoryOpen:
				if missing != "" && !slices.Contains(wanted, missing) {
					wanted = append(wanted, missing)
				}
			default:
				old, next := a, b
				if rel == HistoryContinues || rel == HistorySame && a.later(b) {
					old, next = b, a
				}
				if h.FaultEnded && old != h.Main && old.Term <= h.FaultTerm && slices.Contains(h.Fault, old.Name) {
					continue // retained evidence needs no merge that would change nothing
				}
				if h.merge(old, next) {
					dropped = append(dropped, old.Name)
				}
				h.clearRefused(tiles)
				goto again
			}
		}
	}
	return dropped, wanted
}

// merge removes old, whose history next continues, unless old is evidence from
// an ended fault term. Both are listed. It tells whether old was dropped.
func (h *Heads) merge(old, next *Checkpoint) bool {
	proof := h.FaultEnded && old.Term <= h.FaultTerm && slices.Contains(h.Fault, old.Name)
	h.Loose = slices.DeleteFunc(h.Loose, func(x *Checkpoint) bool {
		return x == old && !proof || h.Main == old && x == next
	})
	if h.Main == old {
		h.Main = next
		if proof {
			h.Loose = append(h.Loose, old)
		}
	}
	return !proof
}

// CheckpointOf reads the members that a holder compares. group is the address group
// that brought the record.
func CheckpointOf(r map[string]any, group string) (*Checkpoint, error) {
	c := &Checkpoint{Group: group}
	var err error
	if c.Name, err = wwap.RecordDigest(r); err != nil {
		return nil, err
	}
	for member, p := range map[string]*uint64{"term": &c.Term, "epoch": &c.Epoch, "size": &c.Size} {
		if *p, err = counterOf(r[member]); err != nil {
			return nil, err
		}
	}
	c.Root, _ = r["root"].(string)
	if err = wwap.CheckDigestText(c.Root); err != nil {
		return nil, err
	}
	if c.Size == 0 && c.Root != Root(nil) { // MSH-004. Otherwise it would contradict every honest one
		return nil, carryErr(wwap.BindingMismatch, "the root of an empty list is the digest of no bytes")
	}
	at, _ := r["issued_at"].(string)
	c.IssuedAt, err = wwap.ParseInstant(at)
	return c, err
}

// TurnOf reads the history and epoch of a valid turn.
func TurnOf(r map[string]any, group string) (*Checkpoint, error) {
	c := &Checkpoint{Group: group}
	var err error
	if c.Name, err = wwap.RecordDigest(r); err != nil {
		return nil, err
	}
	for member, p := range map[string]*uint64{"term": &c.Term, "epoch": &c.Epoch} {
		if *p, err = counterOf(r[member]); err != nil {
			return nil, err
		}
	}
	start, _ := r["start"].(map[string]any)
	if c.Size, err = counterOf(start["size"]); err != nil {
		return nil, err
	}
	c.Root, _ = start["root"].(string)
	if err = wwap.CheckDigestText(c.Root); err != nil {
		return nil, err
	}
	if c.Size == 0 && c.Root != Root(nil) { // MSH-004, as for a checkpoint
		return nil, carryErr(wwap.BindingMismatch, "the root of an empty list is the digest of no bytes")
	}
	at, _ := r["issued_at"].(string)
	c.IssuedAt, err = wwap.ParseInstant(at)
	return c, err
}

// ShouldReport is the duty of whoever relied on a covered checkpoint. listed is
// what a holder shows. It says whether to offer the own one there, and names a
// listed one that contradicts it.
func ShouldReport(own *Checkpoint, listed []*Checkpoint, tiles TileSource) (offer bool, conflict string) { // MSH-065
	offer = true
	for _, x := range listed {
		switch rel, _ := Compare(own, x, tiles); rel {
		case HistoryConflict:
			return true, x.Name
		case HistorySame, HistoryContinued:
			offer = false
		}
	}
	return offer, ""
}
