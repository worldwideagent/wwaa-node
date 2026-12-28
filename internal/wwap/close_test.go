package wwap

import (
	"io"
	"path/filepath"
	"testing"
	"time"
)

// WIR-040. A close can arrive before the very acceptance it names. A
// different clock after recovery must not let that acceptance take effect.
func TestCloseAcrossQuoteExpiry(t *testing.T) {
	c, s := newParty(t, 1, "ask", "spend"), newParty(t, 11, "offer", "record-payment", "serve")
	ev, err := ParseEvidence(c.evidence())
	mustCore(t, err)
	issued, end := "2026-12-22T10:00:00Z", "2026-12-22T11:00:00Z"
	price := M{"asset_id": "test:credit", "exponent": int64(0), "amount": "40"}
	quote := func(caller, expires string) *Record {
		return signed(t, s.work, M{"type": "wwap.quote", "version": int64(1), "quote_id": newID(),
			"issuer": s.name, "caller": caller, "request_digest": RawDigest(nil), "service_id": "echo",
			"price": price, "rail": "prepaid", "record_keeper": s.name, "selected_profiles": []any{},
			"terms": M{"rights": []any{"read"}, "deliver_within_seconds": int64(300), "retain_seconds": int64(86400),
				"refund": "full-if-undelivered", "documents": []any{},
				"payees": []any{M{"identity": s.name, "role": "provider", "amount": "40"}}},
			"issued_at": issued, "expires_at": expires})
	}
	q := quote(c.name, end)
	other := quote(s.name, "2026-12-22T12:00:00Z")
	a := signed(t, c.work, M{"type": "wwap.acceptance", "version": int64(1), "operation_key": "held",
		"caller": c.name, "audience": s.name, "quote_digest": q.Digest(), "max_total": price,
		"issued_at": issued, "expires_at": end})
	closeRecord := signed(t, c.work, M{"type": "wwap.close", "version": int64(1),
		"caller": c.name, "audience": s.name, "operation_key": a.Str("operation_key"),
		"acceptance_digest": a.Digest(), "nonce": "n1", "issued_at": issued})
	t.Run("without close", func(t *testing.T) {
		j, err := OpenFileJournal(filepath.Join(t.TempDir(), "control"))
		mustCore(t, err)
		defer j.Close()
		p := NewProvider(s.name, NewStore(Policy{}), j, func() time.Time { return at(end).Add(-time.Second) })
		mustCore(t, p.AddQuote(q))
		accepted, err := p.Accept(a, ev)
		mustCore(t, err)
		if accepted.State != "accepted" {
			t.Fatal("expected a valid acceptance at the slower clock")
		}
	})
	for _, tc := range []struct {
		name    string
		seconds int
		keep    bool
	}{
		{"open", -1, true}, {"at expiry", 0, true}, {"slower clock", 599, true}, {"last second", 600, true}, {"after", 601, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "decisions")
			now := at(end).Add(time.Duration(tc.seconds) * time.Second)
			open := func() (*Provider, *FileJournal) {
				t.Helper()
				j, err := OpenFileJournal(path)
				mustCore(t, err)
				p := NewProvider(s.name, NewStore(Policy{}), j, func() time.Time { return now })
				p.Sign = SignWith(s.work)
				mustCore(t, p.Replay(path))
				return p, j
			}
			p, j := open()
			t.Cleanup(func() {
				if j != nil {
					j.Close()
				}
			})
			mustCore(t, p.AddQuote(q))
			mustCore(t, p.AddQuote(other)) // Another caller cannot extend this caller's window.
			if tc.keep {
				p.Journal = failedJournal{}
				if _, err := p.CloseOperation(closeRecord, ev); err != io.ErrClosedPipe || len(p.Operations()) != 0 {
					t.Fatalf("acknowledged a close without durable storage: %v", err)
				}
				p.Journal = j
			}
			r, err := p.CloseOperation(closeRecord, ev)
			mustCore(t, err)
			if r.Op.State != "refused" || r.Op.Code != "CLOSED_BY_CALLER" || r.Op.AcceptanceDigest != a.Digest() || r.Receipt != nil {
				t.Fatal("wrong refusal")
			}
			mustCore(t, j.Close())
			j = nil
			p, reopened := open()
			defer reopened.Close()
			if !tc.keep {
				if len(p.Operations()) != 0 {
					t.Fatal("kept an unnecessary refusal")
				}
				return
			}
			if len(p.Operations()) != 1 {
				t.Fatal("missing refusal after restart")
			}
			if tc.seconds == 599 {
				now = now.Add(-600 * time.Second)
			}
			late, err := p.Accept(a, ev)
			mustCore(t, err)
			if late.State != "refused" || late.ID != r.Op.ID || late.Revision != r.Op.Revision || late.Receipt != nil || len(p.Operations()) != 1 {
				t.Fatal("a delayed acceptance changed the refusal")
			}
		})
	}
}
