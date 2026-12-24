package mesh

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The end of the period of a delegation ends only records with a slot, and the
// expired delegation is still returned as evidence for records without one (MSH-007).
// A revocation and a newer identity record also end what it signed without a slot.
func TestWhatEndsARight(t *testing.T) {
	early, late := testStart.Add(time.Hour), testStart.Add(10*day)
	for what, want := range map[string]struct {
		at                                      time.Time
		listing, notice, delegation, asEvidence bool
	}{
		"nothing":        {early, true, true, true, true},
		"its period":     {late, false, true, false, true},
		"a revocation":   {early, false, false, true, true},
		"a newer record": {early, false, false, false, false},
	} {
		t.Run(what, func(t *testing.T) {
			h := openTest(t, wwap.Policy{})
			p := newPerson(t, "rights")
			p.d1["expires_at"] = wwap.FormatInstant(testStart.Add(9 * day))
			signWith(t, p.d1, p.keys[0])
			listing := signWith(t, plainListing(p.id, "one", "/ops/cryo", holdNode, testStart), p.work)
			remark := notice(p.id, nameFor("something"), "wrong", testStart)
			signWith(t, remark, p.work)
			wantResult(t, "the listing", putOne(h, listing, p.evidence(true), testStart), "kept", "")
			wantResult(t, "the notice", putOne(h, remark, p.evidence(true), testStart), "kept", "")
			switch what {
			case "a revocation":
				wantResult(t, what, putOne(h, p.revoke(t, wwap.FormatInstant(testStart)), newEvidence(), testStart), "kept", "")
			case "a newer record":
				wantResult(t, what, putOne(h, p.rotate(t), newEvidence(), testStart), "kept", "")
			}
			h.Expire(want.at)
			for _, x := range []struct {
				name string
				r    obj
				want bool
			}{{"listing", listing, want.listing}, {"notice", remark, want.notice}, {"delegation", p.d1, want.delegation}} {
				if _, have := h.Get(digestOf(t, x.r)); have != x.want {
					t.Errorf("after %s: the %s is returned: %v", what, x.name, have)
				}
			}
			given := h.EvidenceFor(p.id)["delegations"].([]any)
			if (len(given) == 1) != want.asEvidence {
				t.Errorf("after %s: %d delegations as evidence", what, len(given))
			}
		})
	}
}

func TestDeliveredHeldIsNotPublic(t *testing.T) {
	r := obj{"type": "wwap.held", "version": int64(1), "issuer": holdNode,
		"of": obj{"kind": "set", "name": nil}, "root": wwap.RawDigest(nil), "count": "1", "size": nil,
		"from": "0", "to": "1", "state": "delivered", "revision": "1", "withdrawn": false,
		"issued_at": wwap.FormatInstant(testStart), "expires_at": wwap.FormatInstant(testStart.Add(90 * day)),
		"signatures": carrySignature()}
	_, _, _, err := parsePublic(r)
	if wwap.CodeOf(err) != wwap.NotWanted {
		t.Fatalf("got %v, want NOT_WANTED", err)
	}
}

func signedQuestion(t *testing.T, nonce string, issued time.Time) *wwap.Record {
	t.Helper()
	q, err := wwap.CheckRecord(obj{"type": "wwap.find", "version": int64(1), "issuer": holdNode, "audience": holdNode,
		"mesh": "public", "region": "/0", "types": []any{}, "after": nil, "limit": int64(1), "bytes": int64(0),
		"wait": int64(0), "sign": true, "nonce": nonce, "issued_at": wwap.FormatInstant(issued), "signatures": carrySignature()}, "wwap.find")
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestFindQuestionTimeAndNonce(t *testing.T) {
	dir := t.TempDir()
	open := func() *Holder {
		h, err := OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, 2)))
		if err != nil {
			t.Fatal(err)
		}
		h.Now, h.SyncEvery = true, -1
		return h
	}
	h := open()
	if _, _, _, err := h.Find(signedQuestion(t, "one", testStart), holdNode, nil, true, testStart); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := h.Find(signedQuestion(t, "one", testStart), holdNode, nil, true, testStart.Add(time.Minute)); wwap.CodeOf(err) != wwap.NotCurrent {
		t.Fatalf("repeated nonce: %v", err)
	}
	if _, _, _, err := h.Find(signedQuestion(t, "future", testStart.Add(10*time.Minute)), holdNode, nil, true, testStart); wwap.CodeOf(err) != wwap.NotCurrent {
		t.Fatalf("future question: %v", err)
	}
	anonymous := searchFor(t, "/0", []any{}, 1, testStart.Add(24*time.Hour))
	if _, _, _, err := h.Find(anonymous, "", nil, true, testStart); err != nil {
		t.Fatalf("anonymous time is not checked: %v", err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	h = open()
	defer h.Close()
	if _, _, _, err := h.Find(signedQuestion(t, "one", testStart), holdNode, nil, true, testStart.Add(time.Minute)); wwap.CodeOf(err) != wwap.NotCurrent {
		t.Fatalf("nonce after restart: %v", err)
	}
}

func TestDroppedRevocationStillEndsWorkingKey(t *testing.T) {
	h := openTest(t, wwap.Policy{})
	p := newPerson(t, "dropped revocation")
	first := signWith(t, plainListing(p.id, "one", "/ops/cryo", holdNode, testStart), p.work)
	wantResult(t, "working key", putOne(h, first, p.evidence(true), testStart), "kept", "")
	revocation := p.revoke(t, wwap.FormatInstant(testStart))
	wantResult(t, "revocation", putOne(h, revocation, p.evidence(false), testStart), "kept", "")
	if err := h.Drop(digestOf(t, revocation)); err != nil {
		t.Fatal(err)
	}
	later := testStart.Add(day)
	changed := signWith(t, plainListing(p.id, "one", "/ops/cryo", holdNode, later), p.work)
	wantResult(t, "dropped revocation", putOne(h, changed, p.evidence(true), later), "refused", wwap.NotAuthorized)
	changed = signWith(t, plainListing(p.id, "one", "/ops/cryo", holdNode, later), p.keys[0])
	wantResult(t, "identity key", putOne(h, changed, p.evidence(true), later), "kept", "")
}

func TestConsentsOfTwoBooksStayListed(t *testing.T) {
	h := openTest(t, countAsChecked)
	keeper := nameFor("keeper")
	know(t, h, keeper, 0)
	for _, book := range []string{nameFor("book one"), nameFor("book two")} {
		r := obj{"type": "wwap.book-consent", "version": int64(1), "issuer": keeper, "book_record": book,
			"issued_at": wwap.FormatInstant(testStart), "signatures": carrySignature()}
		shelf := &Shelf{Book: book, Terms: map[string]*BookPaper{book: {Name: book, Type: "wwap.book", Members: []string{keeper}, Quorum: 1}}}
		got := h.OfferConsent(Put{Evidence: newEvidence(), Records: []map[string]any{r}}, shelf, "", testStart)[0]
		wantResult(t, "consent", got, "kept", "")
		if names := returned(t, h, ListKey{Kind: "object", Value: book}, []any{"wwap.book-consent"}, testStart); len(names) != 1 {
			t.Fatalf("%d consents listed for one book", len(names))
		}
	}
}

// A record that is too large for the store is refused, and nobody leaves for it. After the operator has lowered the
// limits, the records of others without a key in the region leave (MSH-038).
func TestGuestsLeaveOnlyForWhatFits(t *testing.T) {
	h := openTest(t, countAsChecked)
	h.Now = true
	part := func(text string) Region {
		r, err := ParseRegion(text)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	own, outside, inside := part("68/5"), part("0a/8"), part("6b/8")
	h.SetRegion(&own)
	issuer := nameFor("a common issuer")
	for own.Contains(OfKey(ListKey{Kind: "id", Value: issuer}.Key())) {
		issuer = nameFor(issuer)
	}
	know(t, h, issuer, 0)
	var guests []string
	for i := range 3 {
		id := fmt.Sprint("guest", i)
		m := netStoreListing(t, issuer, id, netStoreTopic(t, outside, id), workingKey, testStart, 2000)
		if got := offerFrom(h, "", testStart, m)[0]; got.Status != "kept" {
			t.Fatal(got.JSON())
		}
		guests = append(guests, member(t, m).Digest())
	}
	left := func() (n int) {
		for _, name := range guests {
			if h.items[name] != nil {
				n++
			}
		}
		return n
	}
	h.Limits.Bytes = int64(justFull(int(h.bytes)))
	large := netStoreListing(t, issuer, "large", netStoreTopic(t, inside, "large"), workingKey, testStart, 60000)
	if got := offerFrom(h, "", testStart, large)[0]; got.Status != "refused" || left() != 3 {
		t.Fatalf("%v, and %d of 3 are left", got.JSON(), left())
	}
	h.Limits.Bytes = h.bytes - 3000
	h.Expire(testStart.Add(2 * time.Minute))
	if left() != 1 {
		t.Fatalf("%d are left after the limit was lowered", left())
	}
}
