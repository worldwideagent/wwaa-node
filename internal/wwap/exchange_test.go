package wwap

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

type M = map[string]any

func key(n byte) *SlhKey {
	s := bytes.Repeat([]byte{n}, 16)
	return NewSlhKey("slh-dsa-shake-128f", s, s, s)
}

func signed(t *testing.T, k *SlhKey, m M) *Record {
	t.Helper()
	if err := SignWith(k)(m); err != nil {
		t.Fatal(err)
	}
	b, err := Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	r, err := ParseRecord(b, "")
	if err != nil {
		t.Fatal(m["type"], err)
	}
	return r
}

type party struct {
	name string
	id   *Record
	work *SlhKey
	del  *Record
	main *SlhKey
}

func newParty(t *testing.T, n byte, purposes ...any) *party {
	p := &party{main: key(n), work: key(n + 1)}
	p.id = signed(t, p.main, M{"type": "wwap.identity", "version": int64(1), "sequence": "0", "identity": nil, "previous": nil, "keys": []any{p.main.KeyObject()},
		"threshold": int64(1), "next": nil, "nonce": "n" + fmt.Sprint(n), "issued_at": "2026-12-01T00:00:00Z"})
	p.name = p.id.Digest()
	p.del = signed(t, p.main, M{"type": "wwap.delegation", "version": int64(1), "delegation_id": "d" + fmt.Sprint(n), "identity": p.name, "identity_sequence": "0",
		"key": p.work.KeyObject(), "purposes": purposes, "limits": []any{M{"asset_id": "test:credit", "exponent": int64(0), "record_keeper": nil, "max_per_operation": "50", "max_total": "60"}},
		"not_before": "2026-12-01T00:00:00Z", "expires_at": "2027-03-01T00:00:00Z"})
	return p
}

func (p *party) evidence() M {
	return M{"identity_records": []any{p.id.Obj}, "delegations": []any{p.del.Obj}, "revocations": []any{}}
}

type failedJournal struct{}

func (failedJournal) Append(any) error { return io.ErrClosedPipe }

// A provider can serve both free and priced requests. Listing only "none"
// is different from leaving the caller's choice of payment open (WIR-028).
func TestRequestAtMixedProvider(t *testing.T) {
	now := at("2026-12-22T10:00:00Z")
	none := M{"rail": "none", "record_keeper": "shop"}
	paid := M{"rail": "clearing", "record_keeper": "bank"}
	for _, tc := range []struct {
		name string
		free bool
		want []any
		code string
	}{
		{"no preference", false, nil, ""},
		{"free only", false, []any{none}, NotAvailable},
		{"free service", true, []any{none}, ""},
		{"common paid pair", false, []any{none, paid}, ""},
		{"different keeper", false, []any{none, M{"rail": "clearing", "record_keeper": "other"}}, NotAvailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			offer := Offer{Identity: "shop", Payment: []any{none, paid}, Free: tc.free}
			req := &Record{Obj: M{"audience": "shop", "payment": tc.want}}
			if err := CheckRequest(req, nil, offer, now); CodeOf(err) != tc.code {
				t.Fatalf("got %v, want code %q", err, tc.code)
			}
		})
	}
}

// TestExchange runs one purchase over the HTTP handler with real signatures
// and restarts between quote, acceptance, delivery and lookup.
func TestExchange(t *testing.T) {
	now := at("2026-12-22T10:00:00Z")
	c, s := newParty(t, 1, "ask", "spend"), newParty(t, 11, "offer", "record-payment", "serve")
	path := filepath.Join(t.TempDir(), "decisions")
	var p *Provider
	var h http.Handler
	var journal *FileJournal
	restart := func() {
		t.Helper()
		if journal != nil {
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
		}
		var err error
		journal, err = OpenFileJournal(path)
		if err != nil {
			t.Fatal(err)
		}
		p = NewProvider(s.name, NewStore(Policy{}), journal, func() time.Time { return now })
		p.Sign = SignWith(s.work)
		if err := p.Replay(path); err != nil {
			t.Fatal(err)
		}
		h = (&Server{P: p, Evidence: s.evidence}).Handler()
	}
	restart()
	t.Cleanup(func() {
		if journal != nil {
			journal.Close()
		}
	})
	money := func(a string) M { return M{"asset_id": "test:credit", "exponent": int64(0), "amount": a} }
	q := signed(t, s.work, M{"type": "wwap.quote", "version": int64(1), "quote_id": "q", "issuer": s.name, "caller": c.name, "request_digest": RawDigest(nil), "service_id": "x",
		"terms": M{"rights": []any{"read"}, "deliver_within_seconds": int64(600), "retain_seconds": int64(86400), "refund": "full-if-undelivered", "documents": []any{},
			"payees": []any{M{"identity": s.name, "role": "provider", "amount": "40"}}},
		"price": money("40"), "rail": "prepaid", "record_keeper": s.name, "selected_profiles": []any{"wwap:provider/1"}, "issued_at": "2026-12-22T10:00:00Z", "expires_at": "2026-12-22T11:00:00Z"})
	p.Journal = failedJournal{}
	if err := p.AddQuote(q); err != io.ErrClosedPipe || len(p.quotes) != 0 {
		t.Fatal("a failed journal write published a quote", err)
	}
	p.Journal = journal
	if err := p.AddQuote(q); err != nil {
		t.Fatal(err)
	}
	restart()
	if _, err := p.SignAgain(q); err != nil {
		t.Fatal("lost a binding quote at restart:", err)
	}
	acc := func(k string, w *SlhKey) *Record {
		return signed(t, w, M{"type": "wwap.acceptance", "version": int64(1), "operation_key": k, "caller": c.name, "audience": s.name, "quote_digest": q.Digest(),
			"max_total": money("40"), "issued_at": "2026-12-22T10:00:00Z", "expires_at": "2026-12-22T10:30:00Z"})
	}
	a := acc("k1", c.work)
	post := func(path string, r *Record) (int, []byte) {
		body := M{"record": r.Obj, "evidence": c.evidence()}
		if withRecords[r.Type] {
			body["with"] = []any{}
		}
		b, _ := Canonical(body)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b)))
		return w.Code, w.Body.Bytes()
	}
	caller := NewStore(Policy{})
	reply := func(b []byte, isClose, repeated bool) *ReplyParts {
		t.Helper()
		r, err := ParseReply(b, q, a, isClose, repeated)
		if err != nil {
			t.Fatal(err, string(b[:min(len(b), 400)]))
		}
		if err := CheckReply(r, q, a, isClose, repeated); err != nil {
			t.Fatal(err)
		}
		if err := caller.Merge(r.Evidence, now); err != nil {
			t.Fatal(err)
		}
		for _, x := range []*Record{r.Operation, r.Answer, r.Receipt} {
			if x != nil {
				if _, err := caller.VerifyRecord(x, now); err != nil {
					t.Fatal(err)
				}
			}
		}
		return r
	}
	other := acc("k1", key(99))
	if st, b := post("/wwap/v1/consultations", other); st != 403 {
		t.Fatal("a stranger's signature", st, string(b))
	}
	p.Journal = failedJournal{}
	if _, err := p.Accept(a, nil); err != io.ErrClosedPipe || len(p.Operations()) != 0 || len(p.acceptances) != 0 {
		t.Fatal("a failed journal write published an acceptance", err)
	}
	p.Journal = journal
	st, b := post("/wwap/v1/consultations", a)
	if st != 202 || reply(b, false, false).Operation.Str("state") != "accepted" {
		t.Fatal(st, string(b))
	}
	if st, b := post("/wwap/v1/consultations", acc("k2", c.work)); st != 409 {
		t.Fatal("one quote, two keys", st, string(b))
	}
	restart()
	content := []byte("result")
	base := func(m M) M {
		m["version"], m["issuer"], m["operation_key"], m["acceptance_digest"] = int64(1), s.name, "k1", a.Digest()
		return m
	}
	ans := signed(t, s.work, base(M{"type": "wwap.answer", "audience": c.name, "content": M{"media_type": "text/plain", "size": "6", "digest": RawDigest(content)},
		"sources": []any{}, "limits": []any{}, "issued_at": "2026-12-22T10:00:00Z"}))
	rc := signed(t, s.work, base(M{"type": "wwap.receipt", "receipt_id": "r", "revision": "1", "previous": nil, "caller": c.name, "provider": s.name, "answer_digest": ans.Digest(), "rail": "prepaid",
		"charged": money("40"), "returned": money("0"), "still_chargeable": money("0"), "payees": q.Map("terms")["payees"], "status": "booked", "recorded_at": "2026-12-22T10:00:00Z"}))
	if _, err := p.Finish(c.name, "k1", Result{State: "ready", Answer: ans, Receipt: rc, Content: content}); err != nil {
		t.Fatal(err)
	}
	restart()
	lookup := func(nonce string) *Record {
		return signed(t, c.work, M{"type": "wwap.lookup", "version": int64(1), "caller": c.name, "audience": s.name, "operation_key": "k1", "acceptance_digest": a.Digest(), "nonce": nonce, "issued_at": FormatInstant(now)})
	}
	look := lookup("n1")
	st, b = post("/wwap/v1/operations/lookup", look)
	r := reply(b, false, false)
	if st != 200 || r.Operation.Str("state") != "ready" || !bytes.Equal(r.Content, content) {
		t.Fatal(st, string(b))
	}
	if len(r.With) != 2 || r.With[0].Digest() != q.Digest() || r.With[1].Digest() != a.Digest() {
		t.Fatal("missing quote or acceptance after restart")
	}
	for i, record := range []*Record{q, a, ans, rc} {
		got := []*Record{r.With[0], r.With[1], r.Answer, r.Receipt}[i]
		if !reflect.DeepEqual(got.Obj, record.Obj) {
			t.Errorf("%s changed on replay", record.Type)
		}
	}
	stored := p.Operations()[0]
	for _, record := range []M{stored.Receipt, stored.Answer} {
		if _, err := CheckRecord(record, ""); err != nil {
			t.Errorf("record unusable after replay: %v", err)
		}
	}
	restart()
	if st, _ := post("/wwap/v1/operations/lookup", look); st != 422 {
		t.Fatal("a lookup sent twice", st)
	}
	cl := signed(t, c.work, M{"type": "wwap.close", "version": int64(1), "caller": c.name, "audience": s.name, "operation_key": "k1", "acceptance_digest": a.Digest(), "nonce": "n2", "issued_at": "2026-12-22T10:00:00Z"})
	st, b = post("/wwap/v1/operations/close", cl)
	if r := reply(b, true, false); st != 200 || r.Answer != nil || r.Receipt == nil {
		t.Fatal(st, string(b))
	}
	ac := NewAccount(q, a)
	if err := ac.ApplyReceipt(r.Receipt); err != nil || ac.Totals().Spent.String() != "40" || ac.Totals().Held.Sign() != 0 {
		t.Fatal(err, ac.Totals())
	}

	now = now.Add(24 * time.Hour)
	restart()
	st, b = post("/wwap/v1/consultations", a)
	if again := reply(b, false, true); st != 200 || again.Operation.Digest() != r.Operation.Digest() || len(p.Operations()) != 1 {
		t.Fatal("lost the decision or accepted twice after expiry")
	}
	st, b = post("/wwap/v1/operations/lookup", lookup("n3"))
	if later := reply(b, false, false); st != 200 || later.Content != nil || later.Answer == nil || later.Receipt == nil || len(later.With) != 2 {
		t.Fatal("wrong result at the end of retention")
	}
}

// Replay can read decisions written before the journal stored papers.
// A failed replay must leave the previous state untouched.
func TestReplayEarlierJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	const old = `{"Op":{"Provider":"s","Caller":"c","Key":"k","State":"refused","Revision":1}}` + "\n"
	if err := os.WriteFile(path, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	p := NewProvider("s", nil, NoJournal{}, time.Now)
	if err := p.Replay(path); err != nil || len(p.Operations()) != 1 || len(p.acceptances) != 0 || len(p.quotes) != 0 {
		t.Fatal(err)
	}
	for _, bad := range []string{`{"Quote":{"type":"wwap.quote"}}`, `{"Op":{"Provider":"someone else"}}`, `{"Op":`} {
		if err := os.WriteFile(path, []byte("{\"Nonce\":\"extra\"}\n"+bad), 0600); err != nil {
			t.Fatal(err)
		}
		if err := p.Replay(path); err == nil || len(p.nonces) != 0 || len(p.Operations()) != 1 || p.Operations()[0].Key != "k" {
			t.Fatal("partial replay", err)
		}
	}
}
