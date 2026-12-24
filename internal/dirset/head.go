package dirset

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

const (
	DirectoryHeadType = "wwap.directory-head"
	HeldRecordType    = "wwap.held"
)

type DirectoryHead struct {
	Type      string    `json:"type"`
	Version   int       `json:"version"`
	Issuer    string    `json:"issuer"`
	Topic     *string   `json:"topic"` // nil means the whole set
	Revision  uint64    `json:"revision"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Count     uint64    `json:"count"`
	Root      Digest    `json:"root"`
	Signature []byte    `json:"signature,omitempty"`
}

func topicKeyOf(topic *string) string {
	if topic == nil {
		return ""
	}
	return *topic
}

func sameTopic(a, b *string) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

func checkTimestamps(issuedAt, expiresAt time.Time, rev uint64) (time.Duration, error) {
	if issuedAt.IsZero() || expiresAt.IsZero() {
		return 0, ErrMalformed
	}
	issued, expires := issuedAt.UTC().Truncate(time.Second), expiresAt.UTC().Truncate(time.Second)
	if !issuedAt.Equal(issued) || !expiresAt.Equal(expires) || issued.Unix() < 0 || rev > uint64(issued.Unix()) {
		return 0, ErrMalformed
	}
	return expires.Sub(issued), nil
}

func verifySigned(issuer string, msg, sig []byte, verify VerifyFunc) error {
	if verify == nil {
		return ErrInvalidSignature
	}
	if err := verify(issuer, msg, sig); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
	}
	return nil
}

func (h DirectoryHead) UnsignedObj() (map[string]any, error) {
	if err := h.Validate(); err != nil {
		return nil, err
	}
	var topic any
	if h.Topic != nil {
		topic = *h.Topic
	}
	return map[string]any{
		"type": h.Type, "version": int64(h.Version), "issuer": h.Issuer, "topic": topic,
		"revision": strconv.FormatUint(h.Revision, 10), "issued_at": wwap.FormatInstant(h.IssuedAt),
		"expires_at": wwap.FormatInstant(h.ExpiresAt), "count": strconv.FormatUint(h.Count, 10), "root": h.Root.String(),
	}, nil
}

func (h DirectoryHead) SignedBytes() ([]byte, error) {
	o, err := h.UnsignedObj()
	if err != nil {
		return nil, err
	}
	return wwap.SignedBytes("wwap.directory-head/1", o)
}

func (h DirectoryHead) Digest() (Digest, error) {
	p, err := h.SignedBytes()
	if err != nil {
		return Digest{}, err
	}
	return ParseDigest(wwap.DigestP(p))
}

func (h DirectoryHead) Validate() error {
	if h.Type != DirectoryHeadType || h.Version != 1 || len(h.Issuer) == 0 || len(h.Issuer) > MaxSlotFieldLen {
		return ErrMalformed
	}
	if h.Topic != nil {
		if err := ValidateTopic(*h.Topic); err != nil {
			return err
		}
	}
	period, err := checkTimestamps(h.IssuedAt, h.ExpiresAt, h.Revision)
	if err != nil || period != HeadLifetime {
		return ErrMalformed
	}
	if h.Count > MaxTotalNames {
		return ErrTooManyNames
	}
	if h.Count == 0 && h.Root != EmptyRoot {
		return ErrBindingMismatch
	}
	return nil
}

func VerifyHead(head DirectoryHead, verify VerifyFunc) error {
	msg, err := head.SignedBytes()
	if err != nil {
		return err
	}
	return verifySigned(head.Issuer, msg, head.Signature, verify)
}

type HeadEntry struct {
	SlotHash   Digest
	RecordName Digest
	Leaf       Digest
}

// BuildHeadEntries computes slot_hash = H(C([issuer, listing_id])) and
// leaf = H(slot_hash || record_name), sorts by (slot_hash, record_name),
// and computes the MSH-004 root via internal/mesh.Root.
func BuildHeadEntries(items []struct {
	Slot       Slot
	RecordName Digest
}) ([]HeadEntry, Digest, error) {
	if len(items) > MaxTotalNames {
		return nil, Digest{}, ErrTooManyNames
	}
	entries := make([]HeadEntry, len(items))
	for i, it := range items {
		sh, err := it.Slot.Hash()
		if err != nil {
			return nil, Digest{}, err
		}
		entries[i] = HeadEntry{SlotHash: sh, RecordName: it.RecordName, Leaf: EntryLeaf(sh, it.RecordName)}
	}
	slices.SortFunc(entries, func(a, b HeadEntry) int {
		return cmp.Or(a.SlotHash.Compare(b.SlotHash), a.RecordName.Compare(b.RecordName))
	})
	leaves := make([]Digest, len(entries))
	for i, e := range entries {
		leaves[i] = e.Leaf
	}
	return entries, TreeRoot(leaves), nil
}

// ObserveOwnHead blocks head signing (single-writer guard) if another process signed
// a higher revision or conflicting head with this directory's key.
func (d *Directory) ObserveOwnHead(head DirectoryHead) error {
	if d == nil {
		return ErrDisabled
	}
	if err := VerifyHead(head, d.cfg.Verify); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if head.Issuer != d.cfg.Issuer {
		return nil
	}
	ts, known := d.topicHeads[topicKeyOf(head.Topic)]
	if !known || head.Revision > ts.LastRevision {
		d.secondWriterBlocked = true
		return ErrSecondWriter
	}
	if head.Revision == ts.LastRevision {
		if dig, err := head.Digest(); err == nil {
			if snap, ok := d.headSnapshots[dig]; ok && snap.head.Count == head.Count && snap.head.Root == head.Root {
				return nil
			}
		}
		for _, snap := range d.headSnapshots {
			if sameTopic(snap.head.Topic, head.Topic) && snap.head.Revision == head.Revision {
				if snap.head.Count != head.Count || snap.head.Root != head.Root {
					d.secondWriterBlocked = true
					return ErrSecondWriter
				}
				return nil
			}
		}
	}
	return nil
}

// SignHead signs a new wwap.directory-head for topic (nil = whole set), persisting
// the head revision before releasing the signed head.
func (d *Directory) SignHead(topic *string) (DirectoryHead, error) {
	if d == nil {
		return DirectoryHead{}, ErrDisabled
	}
	var topicCopy *string
	if topic != nil {
		if err := ValidateTopic(*topic); err != nil {
			return DirectoryHead{}, err
		}
		t := *topic
		topicCopy = &t
	}
	d.durableMu.Lock()
	defer d.durableMu.Unlock()

	tk := topicKeyOf(topicCopy)
	var (
		head     DirectoryHead
		entries  []HeadEntry
		msg      []byte
		sign     SignFunc
		persist  PersistFunc
		snap     DurableState
		prev     TopicHeadState
		hadTopic bool
		stageErr error
	)
	d.withMu(func() {
		if !d.enabled {
			stageErr = ErrDisabled
			return
		}
		if d.secondWriterBlocked {
			stageErr = ErrSecondWriter
			return
		}
		if d.headBlocked {
			stageErr = fmt.Errorf("%w: %s", ErrHeadBlocked, d.headBlockReason)
			return
		}
		now := d.cfg.Clock().UTC().Truncate(time.Second)
		if now.Unix() < 0 {
			stageErr = ErrMalformed
			return
		}
		if missing := d.unrecoveredPromisesLocked(now); missing > 0 {
			stageErr = fmt.Errorf("%w: %d active promises not yet recovered", ErrHeadBlocked, missing)
			return
		}
		sign, persist = d.cfg.Sign, d.cfg.PersistState
		if sign == nil || len(d.cfg.Issuer) == 0 {
			stageErr = ErrInvalidSignature
			return
		}
		prev, hadTopic = d.topicHeads[tk]
		if !hadTopic && len(d.topicHeads) >= MaxTrackedTopics {
			stageErr = ErrTooManyNames
			return
		}
		rev := uint64(now.Unix())
		if hadTopic && (now.Sub(prev.LastIssuedAt) < HeadMinInterval || rev <= prev.LastRevision) {
			stageErr = ErrHeadTooSoon
			return
		}
		d.pruneExpiredLocked(now)
		items := make([]struct {
			Slot       Slot
			RecordName Digest
		}, 0, len(d.slots))
		for _, st := range d.slots {
			if st.contradicted || len(st.records) != 1 {
				continue
			}
			if rec := st.records[0]; rec.InPeriod(now) && rec.MatchesTopic(topicCopy) {
				items = append(items, struct {
					Slot       Slot
					RecordName Digest
				}{Slot: rec.Slot, RecordName: rec.Name})
			}
		}
		var root Digest
		if entries, root, stageErr = BuildHeadEntries(items); stageErr != nil {
			return
		}
		head = DirectoryHead{
			Type: DirectoryHeadType, Version: 1, Issuer: d.cfg.Issuer, Topic: topicCopy,
			Revision: rev, IssuedAt: now, ExpiresAt: now.Add(HeadLifetime), Count: uint64(len(entries)), Root: root,
		}
		if msg, stageErr = head.SignedBytes(); stageErr != nil {
			return
		}
		d.topicHeads[tk] = TopicHeadState{LastRevision: rev, LastIssuedAt: now}
		snap = d.durableSnapshotLocked()
	})
	if stageErr != nil {
		return DirectoryHead{}, stageErr
	}
	if persist != nil {
		if err := persist(snap); err != nil {
			d.withMu(func() {
				if hadTopic {
					d.topicHeads[tk] = prev
				} else {
					delete(d.topicHeads, tk)
				}
			})
			return DirectoryHead{}, err
		}
	}
	sig, err := sign(msg)
	if err != nil {
		return DirectoryHead{}, err
	}
	head.Signature = slices.Clone(sig)
	dig := mustParseDigest(wwap.DigestP(msg))
	d.withMu(func() {
		evictOldest(d.headSnapshots, func(s *headSnapshot) time.Time { return s.head.IssuedAt })
		d.headSnapshots[dig] = &headSnapshot{head: head, entries: entries}
	})
	return head, nil
}

const (
	proofVersion          byte = 0x02
	proofTagInclusion     byte = 0x01
	proofTagAbsenceEmpty  byte = 0x02
	proofTagAbsenceLeft   byte = 0x03
	proofTagAbsenceRight  byte = 0x04
	proofTagAbsenceMiddle byte = 0x05
)

type PathEntry struct {
	Index      uint64
	SlotHash   Digest
	RecordName Digest
	Tiles      []byte
}

func readPathEntry(src []byte) (PathEntry, []byte, error) {
	var e PathEntry
	const fixed = 8 + 2*DigestSize + 4
	if len(src) < fixed {
		return e, nil, ErrMalformed
	}
	e.Index = binary.BigEndian.Uint64(src[:8])
	copy(e.SlotHash[:], src[8:8+DigestSize])
	copy(e.RecordName[:], src[8+DigestSize:8+2*DigestSize])
	n := int(binary.BigEndian.Uint32(src[8+2*DigestSize : fixed]))
	src = src[fixed:]
	if n < 0 || n > MaxBytesPerTurn || len(src) < n {
		return e, nil, ErrMalformed
	}
	e.Tiles = slices.Clone(src[:n])
	return e, src[n:], nil
}

// ProveFromEntries produces an inclusion or absence proof for target over sorted entries.
func ProveFromEntries(entries []HeadEntry, target Slot) ([]byte, bool, error) {
	targetHash, err := target.Hash()
	if err != nil {
		return nil, false, err
	}
	if len(entries) == 0 {
		return []byte{proofVersion, proofTagAbsenceEmpty}, false, nil
	}
	leaves := make([]Digest, len(entries))
	for i, e := range entries {
		leaves[i] = e.Leaf
	}
	build := func(tag byte, idxs ...int) ([]byte, error) {
		out := []byte{proofVersion, tag}
		for _, i := range idxs {
			tiles, err := BuildPath(leaves, uint64(i))
			if err != nil {
				return nil, err
			}
			out = binary.BigEndian.AppendUint64(out, uint64(i))
			out = append(out, entries[i].SlotHash[:]...)
			out = append(out, entries[i].RecordName[:]...)
			out = binary.BigEndian.AppendUint32(out, uint32(len(tiles)))
			out = append(out, tiles...)
		}
		return out, nil
	}
	idx, found := slices.BinarySearchFunc(entries, targetHash, func(e HeadEntry, th Digest) int { return e.SlotHash.Compare(th) })
	switch {
	case found:
		out, err := build(proofTagInclusion, idx)
		return out, err == nil, err
	case idx == 0:
		out, err := build(proofTagAbsenceLeft, 0)
		return out, false, err
	case idx == len(entries):
		out, err := build(proofTagAbsenceRight, len(entries)-1)
		return out, false, err
	default:
		out, err := build(proofTagAbsenceMiddle, idx-1, idx)
		return out, false, err
	}
}

func (d *Directory) Prove(head DirectoryHead, target Slot) ([]byte, bool, error) {
	if d == nil {
		return nil, false, ErrDisabled
	}
	dig, err := head.Digest()
	if err != nil {
		return nil, false, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled {
		return nil, false, ErrDisabled
	}
	snap, ok := d.headSnapshots[dig]
	if !ok {
		return nil, false, ErrBindingMismatch
	}
	return ProveFromEntries(snap.entries, target)
}

func (d *Directory) LatestHead(topic *string) (DirectoryHead, bool) {
	if d == nil {
		return DirectoryHead{}, false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.enabled {
		return DirectoryHead{}, false
	}
	var best DirectoryHead
	found := false
	for _, snap := range d.headSnapshots {
		if sameTopic(snap.head.Topic, topic) && (!found || snap.head.Revision > best.Revision) {
			best, found = snap.head, true
		}
	}
	return best, found
}

func VerifySlotInclusion(head DirectoryHead, target Slot, proofBytes []byte) (Digest, error) {
	if err := head.Validate(); err != nil {
		return Digest{}, err
	}
	targetHash, err := target.Hash()
	if err != nil {
		return Digest{}, err
	}
	if len(proofBytes) < 2 || len(proofBytes) > MaxBytesPerTurn {
		return Digest{}, ErrMalformed
	}
	if proofBytes[0] != proofVersion || proofBytes[1] != proofTagInclusion {
		return Digest{}, ErrBindingMismatch
	}
	e, rest, err := readPathEntry(proofBytes[2:])
	if err != nil || len(rest) != 0 || e.SlotHash != targetHash {
		return Digest{}, ErrBindingMismatch
	}
	if err := CheckPath(EntryLeaf(e.SlotHash, e.RecordName), e.Index, head.Count, e.Tiles, head.Root); err != nil {
		return Digest{}, err
	}
	return e.RecordName, nil
}

func VerifyInclusion(head DirectoryHead, target Slot, recordName Digest, proofBytes []byte) error {
	got, err := VerifySlotInclusion(head, target, proofBytes)
	if err != nil {
		return err
	}
	if got != recordName {
		return ErrBindingMismatch
	}
	return nil
}

func VerifyAbsence(head DirectoryHead, target Slot, proofBytes []byte) error {
	if err := head.Validate(); err != nil {
		return err
	}
	targetHash, err := target.Hash()
	if err != nil {
		return err
	}
	if len(proofBytes) < 2 || len(proofBytes) > MaxBytesPerTurn {
		return ErrMalformed
	}
	if proofBytes[0] != proofVersion {
		return ErrBindingMismatch
	}
	check := func(e PathEntry, wantIdx uint64) error {
		if e.Index != wantIdx {
			return ErrBindingMismatch
		}
		return CheckPath(EntryLeaf(e.SlotHash, e.RecordName), e.Index, head.Count, e.Tiles, head.Root)
	}
	rest := proofBytes[2:]
	switch proofBytes[1] {
	case proofTagAbsenceEmpty:
		if len(rest) != 0 || head.Count != 0 || head.Root != EmptyRoot {
			return ErrBindingMismatch
		}
		return nil
	case proofTagAbsenceLeft:
		right, rem, err := readPathEntry(rest)
		if head.Count == 0 || err != nil || len(rem) != 0 || targetHash.Compare(right.SlotHash) >= 0 {
			return ErrBindingMismatch
		}
		return check(right, 0)
	case proofTagAbsenceRight:
		left, rem, err := readPathEntry(rest)
		if head.Count == 0 || err != nil || len(rem) != 0 || left.SlotHash.Compare(targetHash) >= 0 {
			return ErrBindingMismatch
		}
		return check(left, head.Count-1)
	case proofTagAbsenceMiddle:
		left, rem, err := readPathEntry(rest)
		if head.Count < 2 || err != nil {
			return ErrBindingMismatch
		}
		right, rem2, err := readPathEntry(rem)
		if err != nil || len(rem2) != 0 || right.Index != left.Index+1 || right.Index >= head.Count ||
			left.SlotHash.Compare(targetHash) >= 0 || targetHash.Compare(right.SlotHash) >= 0 {
			return ErrBindingMismatch
		}
		if err := check(left, left.Index); err != nil {
			return err
		}
		return check(right, right.Index)
	default:
		return ErrBindingMismatch
	}
}

type HeldOf struct {
	Kind string  `json:"kind"`
	Name *string `json:"name"`
}

type HeldRecord struct {
	Type      string    `json:"type"`
	Version   int       `json:"version"`
	Issuer    string    `json:"issuer"`
	Revision  uint64    `json:"revision"`
	Of        HeldOf    `json:"of"`
	Root      Digest    `json:"root"`
	Count     uint64    `json:"count"`
	Size      *uint64   `json:"size"`
	From      uint64    `json:"from"`
	To        uint64    `json:"to"`
	State     string    `json:"state"`
	Withdrawn bool      `json:"withdrawn"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Signature []byte    `json:"signature,omitempty"`
}

func (h HeldRecord) Validate() error {
	if h.Type != HeldRecordType || h.Version != 1 || len(h.Issuer) == 0 || len(h.Issuer) > MaxSlotFieldLen {
		return ErrMalformed
	}
	period, err := checkTimestamps(h.IssuedAt, h.ExpiresAt, h.Revision)
	if err != nil || period <= 0 || period > MaxListingPeriod || (h.Withdrawn && period != MaxListingPeriod) ||
		h.Of.Kind != "set" || h.Of.Name != nil || h.Size != nil ||
		h.Count == 0 || h.Count > MaxTotalNames || h.From != 0 || h.To != h.Count ||
		(h.State != "held" && h.State != "delivered") {
		return ErrMalformed
	}
	return nil
}

func (h HeldRecord) UnsignedObj() (map[string]any, error) {
	if err := h.Validate(); err != nil {
		return nil, err
	}
	return map[string]any{
		"type": h.Type, "version": int64(h.Version), "issuer": h.Issuer,
		"revision": strconv.FormatUint(h.Revision, 10), "of": map[string]any{"kind": h.Of.Kind, "name": nil},
		"root": h.Root.String(), "count": strconv.FormatUint(h.Count, 10), "size": nil,
		"from": strconv.FormatUint(h.From, 10), "to": strconv.FormatUint(h.To, 10),
		"state": h.State, "withdrawn": h.Withdrawn,
		"issued_at": wwap.FormatInstant(h.IssuedAt), "expires_at": wwap.FormatInstant(h.ExpiresAt),
	}, nil
}

func (h HeldRecord) CanonicalBytes() ([]byte, error) {
	o, err := h.UnsignedObj()
	if err != nil {
		return nil, err
	}
	return wwap.Canonical(o)
}

func (h HeldRecord) SignedBytes() ([]byte, error) {
	o, err := h.UnsignedObj()
	if err != nil {
		return nil, err
	}
	return wwap.SignedBytes("wwap.held/1", o)
}

func (h HeldRecord) Digest() (Digest, error) {
	p, err := h.SignedBytes()
	if err != nil {
		return Digest{}, err
	}
	return ParseDigest(wwap.DigestP(p))
}

func VerifyHeld(held HeldRecord, verify VerifyFunc) error {
	msg, err := held.SignedBytes()
	if err != nil {
		return err
	}
	return verifySigned(held.Issuer, msg, held.Signature, verify)
}

// PutWithReceipt accepts rec, signs a wwap.held promise lasting until promiseUntil,
// and persists the promise and receipt durably before returning. BUSY creates no promise.
func (d *Directory) PutWithReceipt(rec Record, promiseUntil time.Time) (PutStatus, *HeldRecord, error) {
	if d == nil {
		return StatusRefused, nil, ErrDisabled
	}
	if err := rec.Validate(); err != nil {
		return StatusRefused, nil, err
	}
	var enabled bool
	var check RecordCheckFunc
	d.withMu(func() { enabled, check = d.enabled, d.cfg.CheckRecord })
	if !enabled {
		return StatusRefused, nil, ErrDisabled
	}
	if check != nil {
		if err := check(rec); err != nil {
			return StatusRefused, nil, fmt.Errorf("%w: %v", ErrRecordRejected, err)
		}
	}

	d.durableMu.Lock()
	defer d.durableMu.Unlock()

	var (
		sign    SignFunc
		held    HeldRecord
		msg     []byte
		earlySt PutStatus
		earlyEr error
	)
	d.withMu(func() {
		if !d.enabled {
			earlySt, earlyEr = StatusRefused, ErrDisabled
			return
		}
		sign = d.cfg.Sign
		if sign == nil || len(d.cfg.Issuer) == 0 {
			earlySt, earlyEr = StatusRefused, ErrInvalidSignature
			return
		}
		nowFull := d.cfg.Clock()
		now, until := nowFull.UTC().Truncate(time.Second), promiseUntil.UTC().Truncate(time.Second)
		if now.Unix() < 0 || !until.After(now) || until.Sub(now) > MaxListingPeriod {
			earlySt, earlyEr = StatusRefused, ErrMalformed
			return
		}
		if !nowFull.Before(rec.ExpiresAt) {
			earlySt, earlyEr = StatusRefused, ErrNotCurrent
			return
		}
		if st, exists := d.slots[rec.Slot]; exists {
			if rec.Revision < st.revision {
				earlySt, earlyEr = StatusRefused, ErrNotCurrent
				return
			}
			if rec.Revision == st.revision {
				known := slices.ContainsFunc(st.records, func(cur Record) bool { return cur.Name == rec.Name })
				if !known || st.contradicted {
					earlySt, earlyEr = d.putCheckedLocked(rec)
					return
				}
			} else if len(st.records) == 0 && d.occupiedSlots+1 > d.cfg.MaxNames {
				d.pruneExpiredLocked(nowFull)
				if d.occupiedSlots+1 > d.cfg.MaxNames {
					earlySt, earlyEr = StatusRefused, ErrTooManyNames
					return
				}
			}
		} else {
			if d.occupiedSlots+1 > d.cfg.MaxNames || len(d.slots)+1 > d.cfg.MaxNames*2 {
				d.pruneExpiredLocked(nowFull)
			}
			if d.occupiedSlots+1 > d.cfg.MaxNames || len(d.slots)+1 > d.cfg.MaxNames*2 {
				earlySt, earlyEr = StatusRefused, ErrTooManyNames
				return
			}
		}
		held = HeldRecord{
			Type: HeldRecordType, Version: 1, Issuer: d.cfg.Issuer, Revision: uint64(now.Unix()),
			Of: HeldOf{Kind: "set"}, Root: TreeRoot([]Digest{rec.Name}), Count: 1,
			From: 0, To: 1, State: "held", IssuedAt: now, ExpiresAt: until,
		}
		if msg, earlyEr = held.SignedBytes(); earlyEr != nil {
			earlySt = StatusRefused
		}
	})
	if earlyEr != nil || earlySt != "" {
		return earlySt, nil, earlyEr
	}

	sig, err := sign(msg)
	if err != nil {
		return StatusRefused, nil, err
	}
	held.Signature = slices.Clone(sig)
	heldKey := mustParseDigest(wwap.DigestP(msg)).String()
	rollbackLocked, err := d.persistPromisesUnderDurable([]PromiseRecord{{
		Slot: rec.Slot, RecordName: rec.Name.String(), HeldRoot: held.Root.String(),
		HeldDigest: heldKey, IssuedAt: held.IssuedAt, ExpiresAt: held.ExpiresAt,
	}}, heldKey, &held)
	if err != nil {
		return StatusRefused, nil, err
	}
	var status PutStatus
	d.withMu(func() {
		status, err = d.putCheckedLocked(rec)
		if err != nil || (status != StatusKept && status != StatusKnown) {
			rollbackLocked()
		}
	})
	if err != nil || (status != StatusKept && status != StatusKnown) {
		return status, nil, err
	}
	return status, &held, nil
}

type BrokenPromise struct {
	Directory string
	Topic     *string
	Slot      Slot
	Record    Digest
	Held      HeldRecord
	Head      DirectoryHead
}

type Equivocation struct {
	Directory string
	Topic     *string
	Revision  uint64
	HeadA     DirectoryHead
	HeadB     DirectoryHead
}

type AbsentAtTime struct {
	Directory string
	Topic     *string
	Slot      Slot
	Revision  uint64
	IssuedAt  time.Time
}

type AuditResult struct {
	Outcome       Outcome
	Directory     string
	Topic         *string
	Slot          *Slot
	Record        *Digest
	Revision      uint64
	IssuedAt      time.Time
	Reason        string
	BrokenPromise *BrokenPromise
	Equivocation  *Equivocation
	AbsentAtTime  *AbsentAtTime
}

type ReplacementExcuse struct {
	Successor             *Record
	EarlierHead           *DirectoryHead
	EarlierInclusionProof []byte
	SuccessorHeld         *HeldRecord
	SuccessorHeldIndex    uint64
	SuccessorHeldTiles    []byte
	ContradictionA        *Record
	ContradictionB        *Record
}

type BrokenPromiseInput struct {
	Held           HeldRecord
	HeldIndex      uint64
	HeldTiles      []byte
	Promised       Record
	Head           DirectoryHead
	AbsenceProof   []byte
	CancellingHeld []HeldRecord
	Excuse         *ReplacementExcuse
}

func checkHeldPath(held HeldRecord, name Digest, idx uint64, tiles []byte) error {
	if idx < held.From || idx >= held.To {
		return ErrBindingMismatch
	}
	if len(tiles) == 0 && held.Count == 1 && idx == 0 {
		tiles = name[:]
	}
	return CheckPath(name, idx, held.Count, tiles, held.Root)
}

// AuditBrokenPromise checks whether a directory omitted a listing it promised to hold,
// comparing signed timestamps only.
func AuditBrokenPromise(in BrokenPromiseInput, verify VerifyFunc, checkRecord RecordCheckFunc) AuditResult {
	s, r := in.Promised.Slot, in.Promised.Name
	inconclusive := func(reason string) AuditResult {
		return AuditResult{
			Outcome: OutcomeInconclusive, Directory: in.Head.Issuer, Topic: in.Head.Topic,
			Slot: &s, Record: &r, Revision: in.Head.Revision, IssuedAt: in.Head.IssuedAt, Reason: reason,
		}
	}
	if VerifyHeld(in.Held, verify) != nil {
		return inconclusive("held promise signature or format invalid")
	}
	if in.Held.Withdrawn || in.Held.State != "held" {
		return inconclusive("held record is not an active promise")
	}
	if in.Promised.Validate() != nil || (checkRecord != nil && checkRecord(in.Promised) != nil) {
		return inconclusive("promised listing invalid")
	}
	if checkHeldPath(in.Held, in.Promised.Name, in.HeldIndex, in.HeldTiles) != nil {
		return inconclusive("promised record path does not match held root")
	}
	if VerifyHead(in.Head, verify) != nil {
		return inconclusive("directory head signature or format invalid")
	}
	if in.Head.Issuer != in.Held.Issuer || !in.Promised.MatchesTopic(in.Head.Topic) {
		return inconclusive("head issuer or topic does not match promise")
	}
	if in.Head.IssuedAt.Before(in.Held.IssuedAt.Add(PromiseGrace)) {
		return inconclusive("head issued before 1,200 s grace period elapsed")
	}
	if !in.Head.IssuedAt.Before(in.Held.ExpiresAt) || !in.Promised.InPeriod(in.Head.IssuedAt) {
		return inconclusive("promise or listing was not active at head issued_at")
	}
	for _, other := range in.CancellingHeld {
		if VerifyHeld(other, verify) != nil || other.Issuer != in.Held.Issuer || other.Of.Kind != "set" || other.Root != in.Held.Root {
			continue
		}
		if other.Revision > in.Held.Revision && !other.IssuedAt.After(in.Head.IssuedAt) &&
			(other.Withdrawn || other.State != "held" || !in.Head.IssuedAt.Before(other.ExpiresAt)) {
			return inconclusive("a newer held revision cancelled or shortened the promise")
		}
		if other.Revision == in.Held.Revision {
			b1, e1 := in.Held.CanonicalBytes()
			b2, e2 := other.CanonicalBytes()
			if e1 == nil && e2 == nil && !slices.Equal(b1, b2) {
				return inconclusive("a contradicting held record invalidated the promise")
			}
		}
	}
	if _, err := VerifySlotInclusion(in.Head, in.Promised.Slot, in.AbsenceProof); err == nil {
		return inconclusive("proof shows slot inclusion rather than absence")
	}
	if VerifyAbsence(in.Head, in.Promised.Slot, in.AbsenceProof) != nil {
		return inconclusive("absence proof invalid")
	}
	if in.Excuse != nil && validExcuse(in.Excuse, in.Promised, in.Head, verify, checkRecord) {
		return inconclusive("directory-authenticated successor or slot contradiction excuses absence")
	}
	return AuditResult{
		Outcome: OutcomeBrokenPromise, Directory: in.Head.Issuer, Topic: in.Head.Topic,
		Slot: &s, Record: &r, Revision: in.Head.Revision, IssuedAt: in.Head.IssuedAt,
		Reason:        "listing absent from signed head after grace period while promise and listing were active",
		BrokenPromise: &BrokenPromise{Directory: in.Head.Issuer, Topic: in.Head.Topic, Slot: s, Record: r, Held: in.Held, Head: in.Head},
	}
}

func validExcuse(ex *ReplacementExcuse, promised Record, head DirectoryHead, verify VerifyFunc, checkRecord RecordCheckFunc) bool {
	if ex.ContradictionA != nil && ex.ContradictionB != nil {
		a, b := *ex.ContradictionA, *ex.ContradictionB
		if a.Slot == promised.Slot && b.Slot == promised.Slot && a.Revision == b.Revision && a.Revision >= promised.Revision &&
			a.Name != b.Name && !a.IssuedAt.After(head.IssuedAt) && !b.IssuedAt.After(head.IssuedAt) &&
			a.Validate() == nil && b.Validate() == nil && (checkRecord == nil || (checkRecord(a) == nil && checkRecord(b) == nil)) {
			return true
		}
	}
	if ex.Successor == nil {
		return false
	}
	succ := *ex.Successor
	if succ.Slot != promised.Slot || succ.Revision <= promised.Revision || succ.IssuedAt.After(head.IssuedAt) ||
		succ.Validate() != nil || (checkRecord != nil && checkRecord(succ) != nil) ||
		(succ.InPeriod(head.IssuedAt) && succ.MatchesTopic(head.Topic)) {
		return false
	}
	if ex.EarlierHead != nil && len(ex.EarlierInclusionProof) > 0 {
		eh := *ex.EarlierHead
		if eh.Issuer == head.Issuer && !eh.IssuedAt.After(head.IssuedAt) && VerifyHead(eh, verify) == nil &&
			VerifyInclusion(eh, succ.Slot, succ.Name, ex.EarlierInclusionProof) == nil {
			return true
		}
	}
	if ex.SuccessorHeld != nil {
		sh := *ex.SuccessorHeld
		if sh.Issuer == head.Issuer && !sh.IssuedAt.After(head.IssuedAt) && VerifyHeld(sh, verify) == nil &&
			checkHeldPath(sh, succ.Name, ex.SuccessorHeldIndex, ex.SuccessorHeldTiles) == nil {
			return true
		}
	}
	return false
}

// AuditEquivocation checks whether two valid signed heads commit to different count or root
// for the same (issuer, topic, revision).
func AuditEquivocation(headA, headB DirectoryHead, verify VerifyFunc) AuditResult {
	inconclusive := func(reason string) AuditResult {
		return AuditResult{Outcome: OutcomeInconclusive, Directory: headA.Issuer, Topic: headA.Topic, Revision: headA.Revision, IssuedAt: headA.IssuedAt, Reason: reason}
	}
	if VerifyHead(headA, verify) != nil || VerifyHead(headB, verify) != nil {
		return inconclusive("head signature or format invalid")
	}
	if headA.Issuer != headB.Issuer || headA.Revision != headB.Revision || !sameTopic(headA.Topic, headB.Topic) {
		return inconclusive("issuer, topic, or revision differs")
	}
	if headA.Count == headB.Count && headA.Root == headB.Root {
		return inconclusive("heads commit to the same count and root")
	}
	return AuditResult{
		Outcome: OutcomeEquivocation, Directory: headA.Issuer, Topic: headA.Topic, Revision: headA.Revision, IssuedAt: headA.IssuedAt,
		Reason:       "two valid signed heads with identical issuer, topic, and revision commit to different count or root",
		Equivocation: &Equivocation{Directory: headA.Issuer, Topic: headA.Topic, Revision: headA.Revision, HeadA: headA, HeadB: headB},
	}
}

// AuditAbsence verifies an absence proof without a wwap.held promise (always OutcomeInconclusive).
func AuditAbsence(head DirectoryHead, target Slot, absenceProof []byte, verify VerifyFunc) AuditResult {
	s := target
	res := AuditResult{Outcome: OutcomeInconclusive, Directory: head.Issuer, Topic: head.Topic, Slot: &s, Revision: head.Revision, IssuedAt: head.IssuedAt}
	if VerifyHead(head, verify) != nil {
		res.Reason = "directory head signature or format invalid"
		return res
	}
	if VerifyAbsence(head, target, absenceProof) != nil {
		res.Reason = "absence proof invalid"
		return res
	}
	res.Reason = "this directory did not have the listing at head issued_at"
	res.AbsentAtTime = &AbsentAtTime{Directory: head.Issuer, Topic: head.Topic, Slot: target, Revision: head.Revision, IssuedAt: head.IssuedAt}
	return res
}
