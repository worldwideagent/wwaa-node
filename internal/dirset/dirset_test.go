package dirset

import (
	"crypto/ed25519"
	"crypto/sha3"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

type fakeClock struct {
	now time.Time
}

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

type keyRing struct {
	pubs  map[string]ed25519.PublicKey
	privs map[string]ed25519.PrivateKey
}

func newKeyRing() *keyRing {
	return &keyRing{
		pubs:  make(map[string]ed25519.PublicKey),
		privs: make(map[string]ed25519.PrivateKey),
	}
}

func (kr *keyRing) add(issuer string, seedByte byte) SignFunc {
	var seed [32]byte
	h := sha3.NewSHAKE256()
	_, _ = h.Write([]byte("test-key:" + issuer))
	_, _ = h.Write([]byte{seedByte})
	_, _ = h.Read(seed[:])
	priv := ed25519.NewKeyFromSeed(seed[:])
	kr.privs[issuer] = priv
	kr.pubs[issuer] = priv.Public().(ed25519.PublicKey)
	return func(msg []byte) ([]byte, error) {
		return ed25519.Sign(priv, msg), nil
	}
}

func (kr *keyRing) verify(issuer string, msg, sig []byte) error {
	pub, ok := kr.pubs[issuer]
	if !ok {
		return ErrInvalidSignature
	}
	if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, msg, sig) {
		return ErrInvalidSignature
	}
	return nil
}

func makeRecord(issuer, listingID string, rev uint64, issued time.Time, period time.Duration, withdrawn bool, topics ...string) Record {
	if len(topics) == 0 {
		topics = []string{"/example/items"}
	}
	if withdrawn {
		period = MaxListingPeriod
	}
	body := fmt.Appendf(nil, `{"issuer":%q,"listing_id":%q,"rev":%d,"withdrawn":%v}`, issuer, listingID, rev, withdrawn)
	name := RawDigest(body)
	return Record{
		Slot:      Slot{Issuer: issuer, ListingID: listingID},
		Revision:  rev,
		Name:      name,
		Topics:    topics,
		Withdrawn: withdrawn,
		IssuedAt:  issued.UTC().Truncate(time.Second),
		ExpiresAt: issued.UTC().Truncate(time.Second).Add(period),
		Body:      body,
	}
}

func TestDisabledByDefault(t *testing.T) {
	d, err := NewDirectory(Config{Issuer: "dir-1"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Enabled() {
		t.Fatal("directory must be off by default")
	}
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	rec := makeRecord("alice", "item-1", uint64(now.Unix()), now, 24*time.Hour, false)
	if _, err := d.Put(rec); !errors.Is(err, ErrDisabled) {
		t.Fatalf("Put while disabled: got %v, want ErrDisabled", err)
	}
	if _, err := d.SignHead(nil); !errors.Is(err, ErrDisabled) {
		t.Fatalf("SignHead while disabled: got %v, want ErrDisabled", err)
	}
	if _, err := d.OpenSnapshot(); !errors.Is(err, ErrDisabled) {
		t.Fatalf("OpenSnapshot while disabled: got %v, want ErrDisabled", err)
	}
}

func TestRevisionSafeSelectionAndContradictions(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	d, err := NewDirectory(Config{Issuer: "dir-1", Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	d.Enable()

	// Offer v1 with 10-day period.
	v1 := makeRecord("alice", "slot1", uint64(clk.Now().Unix()), clk.Now(), 10*24*time.Hour, false)
	if st, err := d.Put(v1); err != nil || st != StatusKept {
		t.Fatalf("Put v1: %v %v", st, err)
	}

	// Offer v2 (higher rev) with short 1-hour period.
	clk.Advance(time.Minute)
	v2 := makeRecord("alice", "slot1", uint64(clk.Now().Unix()), clk.Now(), time.Hour, false)
	if st, err := d.Put(v2); err != nil || st != StatusKept {
		t.Fatalf("Put v2: %v %v", st, err)
	}

	// Advance past v2 expiry (while v1 would still be in period): expired successor must NOT revive v1!
	clk.Advance(2 * time.Hour)
	names, err := d.CurrentNames()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 0 {
		t.Fatalf("expired successor revived older offer: got %d names", len(names))
	}
	// Re-offering v1 must be refused by the 90-day slot mark.
	if st, err := d.Put(v1); st != StatusRefused || !errors.Is(err, ErrNotCurrent) {
		t.Fatalf("stale v1 accepted after expired successor: %v %v", st, err)
	}

	// MSH-006 contradiction: two distinct valid records at same revision contribute NEITHER body.
	rev := uint64(clk.Now().Unix())
	cA := makeRecord("bob", "slot2", rev, clk.Now(), 24*time.Hour, false, "/a/one")
	cB := makeRecord("bob", "slot2", rev, clk.Now(), 24*time.Hour, false, "/b/two")
	cB.Body = append(cB.Body, ' ')
	cB.Name = RawDigest(cB.Body)
	if st, err := d.Put(cA); err != nil || st != StatusKept {
		t.Fatalf("Put cA: %v %v", st, err)
	}
	if st, err := d.Put(cB); st != StatusRefused || !errors.Is(err, ErrNotCurrent) {
		t.Fatalf("Put cB expected contradiction refusal: %v %v", st, err)
	}
	names, err = d.CurrentNames()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 0 {
		t.Fatalf("contradicted slot must contribute neither body, got %d names", len(names))
	}
	if _, ok := d.Get(cA.Name); ok {
		t.Fatal("Get returned contradicted record cA")
	}

	// Current controlling withdrawal contributes its name and wins over older offer.
	offer := makeRecord("carol", "slot3", rev, clk.Now(), 10*24*time.Hour, false)
	if _, err := d.Put(offer); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	wd := makeRecord("carol", "slot3", uint64(clk.Now().Unix()), clk.Now(), MaxListingPeriod, true)
	if st, err := d.Put(wd); err != nil || st != StatusKept {
		t.Fatalf("Put withdrawal: %v %v", st, err)
	}
	names, err = d.CurrentNames()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(names, []Digest{wd.Name}) {
		t.Fatalf("withdrawal should be sole controlling name, got %v", names)
	}
}

func TestProofsAllSizesEdgesAndByteMutation(t *testing.T) {
	kr := newKeyRing()
	sign := kr.add("dir-proof", 1)
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}

	for _, count := range []int{0, 1, 16, 17, 257} {
		t.Run(fmt.Sprintf("count=%d", count), func(t *testing.T) {
			d, err := NewDirectory(Config{
				Issuer: "dir-proof",
				Clock:  clk.Now,
				Sign:   sign,
				Verify: kr.verify,
			})
			if err != nil {
				t.Fatal(err)
			}
			d.Enable()

			var recs []Record
			for i := range count {
				r := makeRecord(fmt.Sprintf("iss-%04d", i), fmt.Sprintf("id-%04d", i), uint64(clk.Now().Unix()), clk.Now(), 24*time.Hour, false)
				if _, err := d.Put(r); err != nil {
					t.Fatal(err)
				}
				recs = append(recs, r)
			}

			head, err := d.SignHead(nil)
			if err != nil {
				t.Fatal(err)
			}
			if head.Count != uint64(count) {
				t.Fatalf("head count=%d, want %d", head.Count, count)
			}
			if err := VerifyHead(head, kr.verify); err != nil {
				t.Fatalf("VerifyHead failed: %v", err)
			}

			// Verify inclusion proofs and single-byte mutation for a sample (all for <= 17, edges+sample for 257).
			for i, r := range recs {
				if count > 20 && i > 2 && i < count-3 && i != count/2 {
					continue
				}
				proof, inc, err := d.Prove(head, r.Slot)
				if err != nil || !inc {
					t.Fatalf("Prove inclusion %d: inc=%v err=%v", i, inc, err)
				}
				if err := VerifyInclusion(head, r.Slot, r.Name, proof); err != nil {
					t.Fatalf("VerifyInclusion %d failed: %v", i, err)
				}
				// Every single changed byte must fail.
				for pos := range proof {
					mut := slices.Clone(proof)
					mut[pos] ^= 0x01
					if err := VerifyInclusion(head, r.Slot, r.Name, mut); err == nil {
						t.Fatalf("inclusion proof mutated at byte %d still passed (count=%d)", pos, count)
					}
				}
			}

			// Generate absence targets covering empty, left edge, right edge, and middle.
			var absentTargets []Slot
			if count == 0 {
				absentTargets = append(absentTargets, Slot{Issuer: "nobody", ListingID: "x"})
			} else {
				// Find slots hashing strictly below min, strictly above max, and between two neighbours.
				var hashes []Digest
				for _, r := range recs {
					h, _ := r.Slot.Hash()
					hashes = append(hashes, h)
				}
				slices.SortFunc(hashes, Digest.Compare)
				minH, maxH := hashes[0], hashes[len(hashes)-1]
				var gotLeft, gotRight, gotMid bool
				for k := 0; k < 50000 && (!gotLeft || !gotRight || (count >= 2 && !gotMid)); k++ {
					cand := Slot{Issuer: "probe", ListingID: fmt.Sprintf("p-%d", k)}
					ch, _ := cand.Hash()
					if !gotLeft && ch.Compare(minH) < 0 {
						absentTargets = append(absentTargets, cand)
						gotLeft = true
					} else if !gotRight && ch.Compare(maxH) > 0 {
						absentTargets = append(absentTargets, cand)
						gotRight = true
					} else if count >= 2 && !gotMid && ch.Compare(minH) > 0 && ch.Compare(maxH) < 0 {
						if _, ok := slices.BinarySearchFunc(hashes, ch, Digest.Compare); !ok {
							absentTargets = append(absentTargets, cand)
							gotMid = true
						}
					}
				}
			}

			for _, target := range absentTargets {
				proof, inc, err := d.Prove(head, target)
				if err != nil || inc {
					t.Fatalf("Prove absence %v: inc=%v err=%v", target, inc, err)
				}
				if err := VerifyAbsence(head, target, proof); err != nil {
					t.Fatalf("VerifyAbsence %v failed: %v", target, err)
				}
				for pos := range proof {
					mut := slices.Clone(proof)
					mut[pos] ^= 0x01
					if err := VerifyAbsence(head, target, mut); err == nil {
						t.Fatalf("absence proof mutated at byte %d still passed (count=%d)", pos, count)
					}
				}
			}
			clk.Advance(HeadMinInterval + time.Second)
		})
	}
}

func TestAuditOutcomesAndGuards(t *testing.T) {
	kr := newKeyRing()
	signDir := kr.add("dir-1", 1)
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}

	d, err := NewDirectory(Config{
		Issuer: "dir-1",
		Clock:  clk.Now,
		Sign:   signDir,
		Verify: kr.verify,
	})
	if err != nil {
		t.Fatal(err)
	}
	d.Enable()

	rec := makeRecord("alice", "item-1", uint64(clk.Now().Unix()), clk.Now(), 48*time.Hour, false)
	promiseUntil := clk.Now().Add(24 * time.Hour)
	st, held, err := d.PutWithReceipt(rec, promiseUntil)
	if err != nil || st != StatusKept || held == nil {
		t.Fatalf("PutWithReceipt: st=%v held=%v err=%v", st, held, err)
	}

	// Simulate omission by constructing a head without rec (empty set).
	makeHead := func(at time.Time, rev uint64, entries []HeadEntry) DirectoryHead {
		leaves := make([]Digest, len(entries))
		for i, e := range entries {
			leaves[i] = e.Leaf
		}
		h := DirectoryHead{
			Type:      DirectoryHeadType,
			Version:   1,
			Issuer:    "dir-1",
			Revision:  rev,
			IssuedAt:  at,
			ExpiresAt: at.Add(HeadLifetime),
			Count:     uint64(len(entries)),
			Root:      TreeRoot(leaves),
		}
		msg, err := h.SignedBytes()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signDir(msg)
		if err != nil {
			t.Fatal(err)
		}
		h.Signature = sig
		return h
	}

	emptyProof, _, err := ProveFromEntries(nil, rec.Slot)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Honest directory that is late (1199 s after promise -> before 1200 s grace): inconclusive.
	lateAt := held.IssuedAt.Add(PromiseGrace - time.Second)
	lateHead := makeHead(lateAt, uint64(lateAt.Unix()), nil)
	res := AuditBrokenPromise(BrokenPromiseInput{
		Held:         *held,
		Promised:     rec,
		Head:         lateHead,
		AbsenceProof: emptyProof,
	}, kr.verify, nil)
	if res.Outcome != OutcomeInconclusive {
		t.Fatalf("late head must be inconclusive, got %s (%s)", res.Outcome, res.Reason)
	}

	// 2. At exactly 1200 s after promise and before promise end -> broken_promise!
	// Also proves expired head still supports breach because only signed timestamps are compared.
	breachAt := held.IssuedAt.Add(PromiseGrace)
	breachHead := makeHead(breachAt, uint64(breachAt.Unix()), nil)
	res = AuditBrokenPromise(BrokenPromiseInput{
		Held:         *held,
		Promised:     rec,
		Head:         breachHead,
		AbsenceProof: emptyProof,
	}, kr.verify, nil)
	if res.Outcome != OutcomeBrokenPromise || res.BrokenPromise == nil {
		t.Fatalf("expected broken_promise at 1200s, got %s (%s)", res.Outcome, res.Reason)
	}

	// 3. Promise already ended (at ExpiresAt) -> inconclusive.
	afterEnd := held.ExpiresAt
	endHead := makeHead(afterEnd, uint64(afterEnd.Unix()), nil)
	res = AuditBrokenPromise(BrokenPromiseInput{
		Held:         *held,
		Promised:     rec,
		Head:         endHead,
		AbsenceProof: emptyProof,
	}, kr.verify, nil)
	if res.Outcome != OutcomeInconclusive {
		t.Fatalf("after promise end must be inconclusive, got %s", res.Outcome)
	}

	// 4. Promised listing expired before head.IssuedAt -> inconclusive.
	shortRec := makeRecord("alice", "short", uint64(clk.Now().Unix()), clk.Now(), 30*time.Minute, false)
	_, shortHeld, err := d.PutWithReceipt(shortRec, promiseUntil)
	if err != nil {
		t.Fatal(err)
	}
	afterListing := clk.Now().Add(time.Hour)
	afterListingHead := makeHead(afterListing, uint64(afterListing.Unix()), nil)
	res = AuditBrokenPromise(BrokenPromiseInput{
		Held:         *shortHeld,
		Promised:     shortRec,
		Head:         afterListingHead,
		AbsenceProof: emptyProof,
	}, kr.verify, nil)
	if res.Outcome != OutcomeInconclusive {
		t.Fatalf("expired listing must be inconclusive, got %s", res.Outcome)
	}

	// 5. Replacement/withdrawal: unauthenticated excuse does NOT excuse absence.
	succExpired := makeRecord("alice", "item-1", rec.Revision+10, held.IssuedAt.Add(10*time.Second), 5*time.Minute, false)
	res = AuditBrokenPromise(BrokenPromiseInput{
		Held:         *held,
		Promised:     rec,
		Head:         breachHead,
		AbsenceProof: emptyProof,
		Excuse:       &ReplacementExcuse{Successor: &succExpired},
	}, kr.verify, nil)
	if res.Outcome != OutcomeBrokenPromise {
		t.Fatalf("unauthenticated successor must not excuse absence, got %s", res.Outcome)
	}

	// 6. Directory-authenticated successor (via earlier head inclusion) excuses expired successor!
	earlierAt := held.IssuedAt.Add(2 * time.Minute)
	entriesWithSucc, _, err := BuildHeadEntries([]struct {
		Slot       Slot
		RecordName Digest
	}{{Slot: succExpired.Slot, RecordName: succExpired.Name}})
	if err != nil {
		t.Fatal(err)
	}
	earlierHead := makeHead(earlierAt, uint64(earlierAt.Unix()), entriesWithSucc)
	earlierProof, inc, err := ProveFromEntries(entriesWithSucc, succExpired.Slot)
	if err != nil || !inc {
		t.Fatalf("ProveFromEntries earlier successor: inc=%v err=%v", inc, err)
	}
	res = AuditBrokenPromise(BrokenPromiseInput{
		Held:         *held,
		Promised:     rec,
		Head:         breachHead,
		AbsenceProof: emptyProof,
		Excuse: &ReplacementExcuse{
			Successor:             &succExpired,
			EarlierHead:           &earlierHead,
			EarlierInclusionProof: earlierProof,
		},
	}, kr.verify, nil)
	if res.Outcome != OutcomeInconclusive {
		t.Fatalf("directory-authenticated expired successor must be inconclusive, got %s (%s)", res.Outcome, res.Reason)
	}

	// 7. Withdrawal included in breachHead -> slot is present, inconclusive!
	wd := makeRecord("alice", "item-1", rec.Revision+20, held.IssuedAt.Add(20*time.Second), MaxListingPeriod, true)
	wdEntries, _, err := BuildHeadEntries([]struct {
		Slot       Slot
		RecordName Digest
	}{{Slot: wd.Slot, RecordName: wd.Name}})
	if err != nil {
		t.Fatal(err)
	}
	wdHead := makeHead(breachAt, uint64(breachAt.Unix()), wdEntries)
	wdIncProof, inc, err := ProveFromEntries(wdEntries, wd.Slot)
	if err != nil || !inc {
		t.Fatal(err)
	}
	res = AuditBrokenPromise(BrokenPromiseInput{
		Held:         *held,
		Promised:     rec,
		Head:         wdHead,
		AbsenceProof: wdIncProof,
		Excuse:       &ReplacementExcuse{Successor: &wd},
	}, kr.verify, nil)
	if res.Outcome != OutcomeInconclusive {
		t.Fatalf("head including withdrawal must be inconclusive, got %s", res.Outcome)
	}

	// 8. Cancelled/withdrawn wwap.held cancels promise -> inconclusive.
	cancelHeld := *held
	cancelHeld.IssuedAt = held.IssuedAt.Add(time.Second)
	cancelHeld.Revision = uint64(cancelHeld.IssuedAt.Unix())
	cancelHeld.Withdrawn = true
	cancelHeld.ExpiresAt = cancelHeld.IssuedAt.Add(MaxListingPeriod)
	cMsg, err := cancelHeld.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	cancelHeld.Signature, _ = signDir(cMsg)
	res = AuditBrokenPromise(BrokenPromiseInput{
		Held:           *held,
		Promised:       rec,
		Head:           breachHead,
		AbsenceProof:   emptyProof,
		CancellingHeld: []HeldRecord{cancelHeld},
	}, kr.verify, nil)
	if res.Outcome != OutcomeInconclusive {
		t.Fatalf("cancelled held must be inconclusive, got %s", res.Outcome)
	}

	// 8b. Contradicted wwap.held at same revision -> inconclusive.
	contraHeld := *held
	contraHeld.ExpiresAt = held.ExpiresAt.Add(-time.Hour)
	chMsg, err := contraHeld.SignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	contraHeld.Signature, _ = signDir(chMsg)
	res = AuditBrokenPromise(BrokenPromiseInput{
		Held:           *held,
		Promised:       rec,
		Head:           breachHead,
		AbsenceProof:   emptyProof,
		CancellingHeld: []HeldRecord{contraHeld},
	}, kr.verify, nil)
	if res.Outcome != OutcomeInconclusive {
		t.Fatalf("contradicted held must be inconclusive, got %s", res.Outcome)
	}

	// 8c. MSH-006 listing contradiction excuse -> inconclusive.
	cRecB := rec
	cRecB.Body = append(slices.Clone(rec.Body), ' ')
	cRecB.Name = RawDigest(cRecB.Body)
	res = AuditBrokenPromise(BrokenPromiseInput{
		Held:         *held,
		Promised:     rec,
		Head:         breachHead,
		AbsenceProof: emptyProof,
		Excuse: &ReplacementExcuse{
			ContradictionA: &rec,
			ContradictionB: &cRecB,
		},
	}, kr.verify, nil)
	if res.Outcome != OutcomeInconclusive {
		t.Fatalf("MSH-006 listing contradiction must be inconclusive, got %s", res.Outcome)
	}

	// 9. AuditEquivocation: same count/root (even different sig bytes if non-deterministic) -> inconclusive;
	// different count or root at same (issuer, topic, revision) -> equivocation.
	eqSame := AuditEquivocation(breachHead, breachHead, kr.verify)
	if eqSame.Outcome != OutcomeInconclusive {
		t.Fatalf("identical count/root must be inconclusive, got %s", eqSame.Outcome)
	}
	eqDiff := AuditEquivocation(breachHead, wdHead, kr.verify)
	if eqDiff.Outcome != OutcomeEquivocation || eqDiff.Equivocation == nil {
		t.Fatalf("different count/root at same revision must be equivocation, got %s (%s)", eqDiff.Outcome, eqDiff.Reason)
	}

	// 10. AuditAbsence without promise is ALWAYS inconclusive.
	absRes := AuditAbsence(breachHead, rec.Slot, emptyProof, kr.verify)
	if absRes.Outcome != OutcomeInconclusive || absRes.AbsentAtTime == nil {
		t.Fatalf("AuditAbsence expected inconclusive with AbsentAtTime, got %+v", absRes)
	}
}

func TestDurabilityRestorationSingleWriterAndHeadStore(t *testing.T) {
	kr := newKeyRing()
	signDir := kr.add("dir-guard", 7)
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}

	persistErr := errors.New("disk full")
	var failPersist bool
	var saved DurableState

	d, err := NewDirectory(Config{
		Issuer: "dir-guard",
		Clock:  clk.Now,
		Sign:   signDir,
		Verify: kr.verify,
		PersistState: func(st DurableState) error {
			if failPersist {
				return persistErr
			}
			saved = st
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	d.Enable()

	// Failed persist must NOT release a held receipt or store the record.
	failPersist = true
	rec := makeRecord("alice", "item-1", uint64(clk.Now().Unix()), clk.Now(), 48*time.Hour, false)
	if st, held, err := d.PutWithReceipt(rec, clk.Now().Add(24*time.Hour)); err == nil || held != nil || st != StatusRefused {
		t.Fatalf("failed persist must refuse PutWithReceipt: st=%v held=%v err=%v", st, held, err)
	}
	if _, ok := d.Get(rec.Name); ok {
		t.Fatal("failed persist stored record")
	}

	// Failed persist must NOT release a signed head.
	if _, err := d.SignHead(nil); err == nil {
		t.Fatal("failed persist must fail SignHead")
	}

	// Succeed persist: PutWithReceipt and SignHead work.
	failPersist = false
	if _, _, err := d.PutWithReceipt(rec, clk.Now().Add(24*time.Hour)); err != nil {
		t.Fatalf("PutWithReceipt failed: %v", err)
	}
	h1, err := d.SignHead(nil)
	if err != nil {
		t.Fatalf("SignHead failed: %v", err)
	}

	// Restoration guard: a fresh directory restoring saved durable state without rec in memory
	// must refuse SignHead until the active promise is recovered AND coverage is unblocked.
	d2, err := NewDirectory(Config{
		Issuer: "dir-guard",
		Clock:  clk.Now,
		Sign:   signDir,
		Verify: kr.verify,
	})
	if err != nil {
		t.Fatal(err)
	}
	d2.Enable()
	d2.RestoreDurable(saved)
	d2.SetHeadBlocked(true, "MSH-037 coverage restoring")
	clk.Advance(HeadMinInterval + time.Second)
	if _, err := d2.SignHead(nil); !errors.Is(err, ErrHeadBlocked) {
		t.Fatalf("SignHead must fail while coverage blocked: %v", err)
	}
	d2.SetHeadBlocked(false, "")
	if d2.UnrecoveredPromises() != 1 {
		t.Fatalf("expected 1 unrecovered promise, got %d", d2.UnrecoveredPromises())
	}
	if _, err := d2.SignHead(nil); !errors.Is(err, ErrHeadBlocked) {
		t.Fatalf("SignHead must fail while active promise unrecovered: %v", err)
	}
	// Recover the promised record -> SignHead succeeds.
	if _, err := d2.Put(rec); err != nil {
		t.Fatal(err)
	}
	if _, err := d2.SignHead(nil); err != nil {
		t.Fatalf("SignHead after recovery failed: %v", err)
	}

	// Single-writer guard: observing a higher-revision signed head from another process blocks signing.
	clk.Advance(HeadMinInterval + time.Second)
	foreignHead := h1
	foreignHead.Revision = uint64(clk.Now().Unix())
	foreignHead.IssuedAt = clk.Now()
	foreignHead.ExpiresAt = clk.Now().Add(HeadLifetime)
	msg, _ := foreignHead.SignedBytes()
	foreignHead.Signature, _ = signDir(msg)
	if err := d.ObserveOwnHead(foreignHead); !errors.Is(err, ErrSecondWriter) {
		t.Fatalf("ObserveOwnHead expected ErrSecondWriter, got %v", err)
	}
	if _, err := d.SignHead(nil); !errors.Is(err, ErrSecondWriter) {
		t.Fatalf("SignHead must stay blocked after second writer detected, got %v", err)
	}

	// HeadStore independent exchange catches equivocation.
	hs := NewHeadStore()
	if res, err := hs.Add(h1, kr.verify); err != nil || res.Outcome != OutcomeInconclusive {
		t.Fatalf("HeadStore.Add h1: %v %+v", err, res)
	}
	conflicting := h1
	conflicting.Count = 0
	conflicting.Root = EmptyRoot
	cmsg, _ := conflicting.SignedBytes()
	conflicting.Signature, _ = signDir(cmsg)
	res, err := hs.Add(conflicting, kr.verify)
	if err != nil || res.Outcome != OutcomeEquivocation {
		t.Fatalf("HeadStore.Add conflicting expected equivocation: err=%v res=%+v", err, res)
	}
	if len(hs.ForExchange(10)) < 2 {
		t.Fatalf("ForExchange should share both conflicting heads at newest revision")
	}
}

func TestCommittedSnapshotReconciliationAndRestart(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	local, err := NewDirectory(Config{Issuer: "dir-A", Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	remote, err := NewDirectory(Config{Issuer: "dir-B", Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	local.Enable()
	remote.Enable()

	rng := rand.New(rand.NewPCG(42, 99))
	for i := range 300 {
		r := makeRecord(fmt.Sprintf("iss-%d", i), fmt.Sprintf("item-%d", rng.IntN(100000)), uint64(clk.Now().Unix()), clk.Now(), 24*time.Hour, false)
		if i < 250 {
			_, _ = local.Put(r)
			_, _ = remote.Put(r)
		} else if i < 280 {
			_, _ = remote.Put(r) // missing locally
		} else {
			_, _ = local.Put(r) // missing remotely
		}
	}

	stats, err := ReconcileInMemory(local, remote, true, 64)
	if err != nil {
		t.Fatalf("ReconcileInMemory failed: %v", err)
	}
	if stats.NamesMissing != 30 || stats.NamesToOffer != 20 {
		t.Fatalf("unexpected diff counts: missing=%d offer=%d", stats.NamesMissing, stats.NamesToOffer)
	}
	// Verify local now has all 280 remote records.
	remoteNames, _ := remote.CurrentNames()
	for _, nm := range remoteNames {
		if _, ok := local.Get(nm); !ok {
			t.Fatalf("local missing reconciled record %s", nm)
		}
	}

	// Test snapshot expiry triggers clean restart without mixing old and new roots.
	rec, err := NewReconciler(local, false)
	if err != nil {
		t.Fatal(err)
	}
	step, err := rec.NextStep(clk.Now(), 64)
	if err != nil || step.Kind != StepOpenSnapshot {
		t.Fatalf("expected StepOpenSnapshot, got %v %v", step.Kind, err)
	}
	resp, err := remote.Find(FindRequest{Mesh: "public", Region: WholeSpace.String(), Types: []string{ListingRecordType}, Limit: 16})
	if err != nil {
		t.Fatal(err)
	}
	snapID, _ := ParseDigest(resp.Reconcile.Snapshot)
	root, _ := ParseDigest(resp.Reconcile.Root)
	if err := rec.ApplyOpenSnapshot(snapID, resp.Reconcile.ExpiresAt, resp.Reconcile.Count, root, nil); err != nil {
		t.Fatal(err)
	}
	// Advance past snapshot lifetime -> NextStep restarts cleanly from StepOpenSnapshot.
	clk.Advance(HeadLifetime + time.Second)
	step, err = rec.NextStep(clk.Now(), 64)
	if err != nil || step.Kind != StepOpenSnapshot {
		t.Fatalf("expired snapshot must restart with StepOpenSnapshot, got %v %v", step.Kind, err)
	}
	if rec.Stats().Restarts != 1 {
		t.Fatalf("expected 1 restart, got %d", rec.Stats().Restarts)
	}

	// Inconsistent root from remote aborts the run cleanly with ErrBindingMismatch.
	badRec, err := NewReconciler(local, false)
	if err != nil {
		t.Fatal(err)
	}
	fakeRoot := RawDigest([]byte("wrong-root"))
	if err := badRec.ApplyOpenSnapshot(snapID, clk.Now().Add(HeadLifetime), 1, fakeRoot, []Digest{RawDigest([]byte("other"))}); !errors.Is(err, ErrBindingMismatch) {
		t.Fatalf("inconsistent root must abort with ErrBindingMismatch, got %v", err)
	}
}

func TestBusyBeforeAcceptanceCreatesNoPromise(t *testing.T) {
	kr := newKeyRing()
	sign := kr.add("dir-cap", 5)
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	d, err := NewDirectory(Config{Issuer: "dir-cap", Clock: clk.Now, Sign: sign, Verify: kr.verify, MaxNames: 1})
	if err != nil {
		t.Fatal(err)
	}
	d.Enable()
	r1 := makeRecord("alice", "1", uint64(clk.Now().Unix()), clk.Now(), 24*time.Hour, false)
	r2 := makeRecord("bob", "2", uint64(clk.Now().Unix()), clk.Now(), 24*time.Hour, false)
	if st, h, err := d.PutWithReceipt(r1, clk.Now().Add(12*time.Hour)); err != nil || st != StatusKept || h == nil {
		t.Fatalf("first PutWithReceipt: %v %v %v", st, h, err)
	}
	if st, h, err := d.PutWithReceipt(r2, clk.Now().Add(12*time.Hour)); !errors.Is(err, ErrTooManyNames) || st != StatusRefused || h != nil {
		t.Fatalf("second PutWithReceipt must refuse with BUSY and nil receipt: %v %v %v", st, h, err)
	}
	if len(d.DurableSnapshot().Promises) != 1 {
		t.Fatalf("BUSY refusal must create no promise, got %d", len(d.DurableSnapshot().Promises))
	}
}

func TestPerTopicHeadCadenceAndSlotRules(t *testing.T) {
	kr := newKeyRing()
	sign := kr.add("dir-topics", 3)
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}

	d, err := NewDirectory(Config{Issuer: "dir-topics", Clock: clk.Now, Sign: sign, Verify: kr.verify})
	if err != nil {
		t.Fatal(err)
	}
	d.Enable()

	r1 := makeRecord("alice", "a1", uint64(clk.Now().Unix()), clk.Now(), 24*time.Hour, false, "/ops/cryo")
	r2 := makeRecord("bob", "b1", uint64(clk.Now().Unix()), clk.Now(), 24*time.Hour, false, "/food/bread")
	_, _ = d.Put(r1)
	_, _ = d.Put(r2)

	hAll, err := d.SignHead(nil)
	if err != nil || hAll.Count != 2 {
		t.Fatalf("SignHead(nil): count=%d err=%v", hAll.Count, err)
	}
	// Signing same slot (nil) within 600s fails.
	clk.Advance(599 * time.Second)
	if _, err := d.SignHead(nil); !errors.Is(err, ErrHeadTooSoon) {
		t.Fatalf("expected ErrHeadTooSoon for same topic slot, got %v", err)
	}
	// Distinct topic slot (/ops/cryo) has its own per-topic head slot.
	topic := "/ops/cryo"
	hTopic, err := d.SignHead(&topic)
	if err != nil || hTopic.Count != 1 {
		t.Fatalf("SignHead(/ops/cryo): count=%d err=%v", hTopic.Count, err)
	}
	// Signing /ops/cryo again within 600s fails.
	if _, err := d.SignHead(&topic); !errors.Is(err, ErrHeadTooSoon) {
		t.Fatalf("expected ErrHeadTooSoon for /ops/cryo, got %v", err)
	}
	// After 600s from hAll, nil slot can sign again with strictly higher revision.
	clk.Advance(time.Second)
	hAll2, err := d.SignHead(nil)
	if err != nil || hAll2.Revision <= hAll.Revision {
		t.Fatalf("SignHead(nil) after 600s: rev=%d prev=%d err=%v", hAll2.Revision, hAll.Revision, err)
	}
}

func TestReconcileNormalFetchReplacementCompletesWithoutRestart(t *testing.T) {
	clk := &fakeClock{now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)}
	local, _ := NewDirectory(Config{Issuer: "local", Clock: clk.Now})
	remote, _ := NewDirectory(Config{Issuer: "remote", Clock: clk.Now})
	local.Enable()
	remote.Enable()

	oldRec := makeRecord("alice", "slot-1", uint64(clk.Now().Unix()-10), clk.Now().Add(-10*time.Second), time.Hour, false)
	newRec := makeRecord("alice", "slot-1", uint64(clk.Now().Unix()), clk.Now(), time.Hour, false)
	if _, err := local.Put(oldRec); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Put(newRec); err != nil {
		t.Fatal(err)
	}
	stats, err := ReconcileInMemory(local, remote, false, 16)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Restarts != 0 {
		t.Fatalf("normal fetched slot replacement caused %d restarts, want 0", stats.Restarts)
	}
	if _, ok := local.Get(newRec.Name); !ok {
		t.Fatal("local did not hold replacement record after reconcile")
	}
}
