package wwap

import (
	"testing"
	"time"
)

// TestRightUntilChecksNotBeforeAndRevocationHeldTime checks WIR-009, WIR-022 and WIR-023:
// a delegation whose not_before lies in the future gives no right for a slotless record,
// and a revocation takes effect at the later of effective_at and when it was first held.
func TestRightUntilChecksNotBeforeAndRevocationHeldTime(t *testing.T) {
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	p := newParty(t, 21, "mesh", "offer")
	workID := p.work.KeyObject()["key_id"].(string)

	del := func(id string, from, until time.Time) *Record {
		return signed(t, p.main, M{
			"type": "wwap.delegation", "version": int64(1), "delegation_id": id,
			"identity": p.name, "identity_sequence": "0", "key": p.work.KeyObject(),
			"purposes": []any{"mesh", "offer"}, "limits": []any{},
			"not_before": FormatInstant(from), "expires_at": FormatInstant(until),
		})
	}
	rev := func(id string, at time.Time) *Record {
		return signed(t, p.main, M{
			"type": "wwap.revocation", "version": int64(1),
			"identity": p.name, "identity_sequence": "0",
			"delegation_ids": []any{id}, "effective_at": FormatInstant(at),
			"reason": "compromised",
		})
	}

	// d1 is active and revoked; d2 is for the same working key but starts 20 days later.
	d1 := del("d1", base.Add(-day), base.Add(10*day))
	d2 := del("d2", base.Add(20*day), base.Add(30*day))
	rv1 := rev("d1", base)

	s := NewCopies(Policy{})
	ev, err := ParseEvidence(M{
		"identity_records": []any{p.id.Obj},
		"delegations":      []any{d1.Obj, d2.Obj},
		"revocations":      []any{rv1.Obj},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Merge(ev, base.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if until := s.RightUntil("wwap.notice", p.name, []string{workID}, false, base.Add(time.Hour)); !until.IsZero() {
		t.Errorf("future delegation kept slotless record alive: RightUntil = %v, want zero", until)
	}

	// Revocation effective_at = T+1d, first held at T+5d; at T+3d it takes effect at T+5d.
	s2 := NewCopies(Policy{})
	rvLate := rev("d1", base.Add(day))
	s2.Restore(p.name, []HeldEvidence{
		{Record: p.id, At: base},
		{Record: d1, At: base},
		{Record: rvLate, At: base.Add(5 * day)},
	}, false)
	checkAt := base.Add(3 * day)
	want := base.Add(5 * day)
	if until := s2.RightUntil("wwap.notice", p.name, []string{workID}, false, checkAt); !until.Equal(want) {
		t.Fatalf("RightUntil at %v = %v, want %v", checkAt, until, want)
	}
}

// TestRestoreKeepsRevocationWithoutIdentityChain checks WIR-021: a restored revocation
// survives even when no identity records are held yet, and applies once seq 0 is merged.
func TestRestoreKeepsRevocationWithoutIdentityChain(t *testing.T) {
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	p := newParty(t, 25, "mesh", "offer")
	workID := p.work.KeyObject()["key_id"].(string)

	d1 := signed(t, p.main, M{
		"type": "wwap.delegation", "version": int64(1), "delegation_id": "d1",
		"identity": p.name, "identity_sequence": "0", "key": p.work.KeyObject(),
		"purposes": []any{"mesh", "offer"}, "limits": []any{},
		"not_before": FormatInstant(base.Add(-day)), "expires_at": FormatInstant(base.Add(300 * day)),
	})
	rv := signed(t, p.main, M{
		"type": "wwap.revocation", "version": int64(1),
		"identity": p.name, "identity_sequence": "0",
		"delegation_ids": []any{"d1"}, "effective_at": FormatInstant(base),
		"reason": "compromised",
	})

	s := NewCopies(Policy{})
	if n := s.Restore(p.name, []HeldEvidence{{Record: rv, At: base}}, false); n != 0 {
		t.Fatalf("restored chain length = %d, want 0", n)
	}
	if s.Current(p.name) != nil {
		t.Fatal("Current should be nil when chain is empty")
	}
	ev, err := ParseEvidence(M{
		"identity_records": []any{p.id.Obj},
		"delegations":      []any{d1.Obj},
		"revocations":      []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Merge(ev, base.Add(day)); err != nil {
		t.Fatal(err)
	}
	if until := s.RightUntil("wwap.listing", p.name, []string{workID}, true, base.Add(day)); !until.IsZero() {
		t.Fatalf("revoked delegation stayed active after Restore without chain: RightUntil = %v", until)
	}
}
