package mesh

import (
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The full store of MSH-037 and MSH-038.

// halfStore has a region of one bit and records of others on both sides of it. All
// their issuers are known, so no evidence needs room.
type halfStore struct {
	*Holder
	t               *testing.T
	foreign, inside []obj
	topics          map[string]string
}

func newHalfStore(t *testing.T, foreign, inside int) *halfStore {
	s := &halfStore{Holder: openTest(t, countAsChecked), t: t, topics: map[string]string{}}
	s.Limits.Checks, s.Limits.AllChecks = 1<<30, 1<<30
	own, err := ParseRegion("0/1")
	if err != nil {
		t.Fatal(err)
	}
	s.SetRegion(&own)
	for i := 0; len(s.foreign) < foreign || len(s.inside) < inside; i++ {
		id := nameFor(fmt.Sprint("issuer ", i))
		s.topics[id] = fmt.Sprint("/topic/", i)
		m := s.revision(id, 0, 0)
		if list := &s.foreign; !s.Holder.inside(KeysOf(member(t, m))) {
			if len(*list) < foreign {
				know(t, s.Holder, id, 0)
				*list = append(*list, m)
			}
		} else if len(s.inside) < inside {
			know(t, s.Holder, id, 0)
			s.inside = append(s.inside, m)
		}
	}
	return s
}

// revision gives the listing of an issuer at a later second, with a longer summary.
func (s *halfStore) revision(id string, later, longer int) obj {
	m := plainListing(id, "x", s.topics[id], id, testStart.Add(time.Duration(later)*time.Second))
	m["summary"] = strings.Repeat("s", longer)
	return formSigned(m, "AAAA")
}

// offer offers one record as something that the node asked for, without the limits for one sender.
func (s *halfStore) offer(m obj, now time.Time) Result { return offerFrom(s.Holder, "", now, m)[0] }

// justFull gives the limit whose part for all that is not urgent (MSH-023) is n.
func justFull(n int) int {
	most := n
	for most-most/urgentReserve < n {
		most++
	}
	return most
}

func (s *halfStore) holds(list []obj) (out []bool) {
	for _, m := range list {
		out = append(out, s.items[member(s.t, m).Digest()] != nil)
	}
	return out
}

func size(t *testing.T, m obj) int64 {
	raw, err := wwap.Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	return int64(len(raw))
}

// sums compares the counters of the guests with the items, and the store with its limits.
func (s *halfStore) sums() {
	s.t.Helper()
	var want share
	for _, it := range s.items {
		if it.Type != "" && !it.Own && !isEvidence(it.Type) && !s.duty(it) {
			want = want.plus(share{1, len(it.Keys), it.Size})
		}
	}
	if want != s.guests.share {
		s.t.Fatalf("the guests are %v and counted as %v", want, s.guests.share)
	}
	if s.records > s.Limits.Records || s.bytes > s.Limits.Bytes || s.keys > s.Limits.Keys {
		s.t.Fatalf("%d records with %d bytes and %d keys are above the limits", s.records, s.bytes, s.keys)
	}
}

// A new record without a key in the region pushes out nobody, and one with a key takes
// the place of the one that nobody has offered for longest.
func TestForeignRecordInAFullStore(t *testing.T) {
	s := newHalfStore(t, 6, 5)
	for i, m := range s.foreign[:4] {
		wantResult(t, fmt.Sprint("foreign ", i), s.offer(m, testStart.Add(time.Duration(i)*time.Second)), "kept", "")
	}
	s.offer(s.foreign[0], testStart.Add(2*day)) // the first one is offered again, so the second is the oldest
	now := testStart.Add(2*day + time.Minute)
	s.Limits.Records = justFull(s.records)
	wantResult(t, "the fifth", s.offer(s.foreign[4], now), "refused", wwap.Busy)
	if got := s.holds(s.foreign[:4]); slices.Contains(got, false) {
		t.Fatalf("after the refused one the foreign records are %v", got)
	}
	if s.Full() {
		t.Error("a foreign record without a place is no lack for the region")
	}
	want := []bool{true, true, true, true}
	for i, gone := range []int{1, 2, 3, 0} {
		wantResult(t, fmt.Sprint("region ", i), s.offer(s.inside[i], now), "kept", "")
		if want[gone] = false; !slices.Equal(s.holds(s.foreign[:4]), want) {
			t.Fatalf("after %d of the region the foreign records are %v, want %v", i+1, s.holds(s.foreign[:4]), want)
		}
		s.sums()
	}
	wantResult(t, "no foreign one is left", s.offer(s.inside[4], now), "refused", wwap.Busy)
	if got := s.holds(s.inside[:4]); slices.Contains(got, false) || !s.Full() {
		t.Fatalf("the region holds %v, full: %v", got, s.Full())
	}
	wantResult(t, "a foreign one then", s.offer(s.foreign[5], now), "refused", wwap.Busy)
	s.Limits.Records = justFull(s.records + 1)
	if s.Full() {
		t.Error("there is room and the store is still called full")
	}
	wantResult(t, "with room again", s.offer(s.inside[4], now), "kept", "")
}

// Without the present rules nothing leaves.
func TestAFullStoreBeforeTheRule(t *testing.T) {
	s := newHalfStore(t, 2, 1)
	s.Now = false
	for _, m := range s.foreign {
		s.offer(m, testStart)
	}
	s.Limits.Records = justFull(s.records)
	wantResult(t, "region", s.offer(s.inside[0], testStart), "refused", wwap.Busy)
	if s.Full() || slices.Contains(s.holds(s.foreign), false) {
		t.Errorf("full: %v, foreign records: %v", s.Full(), s.holds(s.foreign))
	}
}

// A newer revision of a foreign record is taken, also a longer one. Others make room
// only for the bytes by which it is longer, and the one that it replaces is none of them.
func TestLongerRevisionInAFullStore(t *testing.T) {
	for _, inside := range []bool{false, true} {
		s := newHalfStore(t, 4, 1)
		first := s.foreign[0]
		if inside {
			first = s.inside[0]
		}
		s.offer(first, testStart)
		for i, m := range s.foreign[1:] {
			s.offer(m, testStart.Add(time.Duration(i+1)*time.Second))
		}
		most := s.bytes
		s.Limits.Bytes = int64(justFull(int(most)))
		id, now := first["issuer"].(string), testStart.Add(time.Minute)
		longer := s.revision(id, 1, int(size(t, s.foreign[1]))+1) // one byte more than the next one has
		wantResult(t, "the longer one", s.offer(longer, now), "kept", "")
		if got, want := s.holds(append([]obj{first}, s.foreign[1:]...)), []bool{false, false, false, true}; !slices.Equal(got, want) {
			t.Errorf("in the region %v: the records after it are %v, want %v", inside, got, want)
		}
		if s.items[member(t, longer).Digest()] == nil || s.bytes > most {
			t.Errorf("in the region %v: %d bytes with room for %d", inside, s.bytes, most)
		}
		s.sums()
		left := s.records
		s.Limits.Bytes = int64(justFull(int(size(t, longer))))
		wantResult(t, "too long for the whole store", s.offer(s.revision(id, 2, 1000), now), "refused", wwap.Busy)
		if s.records != left || s.Full() != inside {
			t.Errorf("in the region %v: %d records of %d, full %v", inside, s.records, left, s.Full())
		}
	}
}

// The evidence of an unknown issuer needs room too. It is counted with its record, so
// both find their place or nobody leaves.
func TestEvidenceInAFullStore(t *testing.T) {
	p := newPerson(t, "full store")
	m := signWith(t, plainListing(p.id, "x", "/topic/x", p.id, testStart), p.work)
	own := OfKey(ListKey{"id", p.id}.Key()).First(1) // so its evidence has a key in the region too
	var others []*person
	for i := 0; len(others) < 8; i++ {
		q := newPerson(t, fmt.Sprint("other ", i))
		if !own.Contains(OfKey(ListKey{"id", q.id}.Key())) {
			others = append(others, q)
		}
	}
	for _, room := range []int{3, 2} { // one listing, one identity record and one delegation
		h := openTest(t, wwap.Policy{})
		h.SetRegion(&own)
		var names []string
		for i, q := range others {
			for j := 0; ; j++ {
				l := signWith(t, plainListing(q.id, "x", fmt.Sprintf("/other/%d-%d", i, j), q.id, testStart), q.work)
				if r := member(t, l); !h.inside(KeysOf(r)) {
					if got := h.Offer(Put{Evidence: q.evidence(true), Records: []map[string]any{l}}, fmt.Sprint("group ", i), testStart.Add(time.Duration(i)*time.Second))[0]; got.Status != "kept" {
						t.Fatalf("%v", codeOf(got))
					}
					names = append(names, r.Digest())
					break
				}
			}
		}
		if room == 2 { // only two guests: the other records are evidence, which stays
			for _, n := range names[2:] {
				h.commit(&change{Drop: []string{n}}, nil, false)
			}
		}
		h.Limits.Records = justFull(h.records)
		before := h.records
		got := h.Offer(Put{Evidence: p.evidence(true), Records: []map[string]any{m}}, "group", testStart.Add(time.Minute))[0]
		if room == 3 {
			wantResult(t, "with evidence", got, "kept", "")
			if h.records != before || h.items[names[2]] != nil || h.items[names[3]] == nil {
				t.Errorf("%d records after %d, the third %v, the fourth %v", h.records, before, h.items[names[2]] != nil, h.items[names[3]] != nil)
			}
			continue
		}
		wantResult(t, "no room for its evidence", got, "refused", wwap.Busy)
		if h.records != before || !h.Full() {
			t.Errorf("%d records after %d, full %v", h.records, before, h.Full())
		}
	}
}

// What has left is gone after a restart too.
func TestGuestsStayAwayAfterARestart(t *testing.T) {
	s := newHalfStore(t, 3, 1)
	for i, m := range s.foreign {
		s.offer(m, testStart.Add(time.Duration(i)*time.Second))
	}
	s.Limits.Records = justFull(s.records)
	wantResult(t, "region", s.offer(s.inside[0], testStart.Add(time.Minute)), "kept", "")
	want := s.holds(append(slices.Clone(s.foreign), s.inside...))
	dir, own := filepath.Dir(s.log.path), s.own
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	h, err := OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	h.SetRegion(own)
	s.Holder = h
	t.Cleanup(func() { h.Close() })
	if got := s.holds(append(slices.Clone(s.foreign), s.inside...)); !slices.Equal(got, want) || got[0] || !got[3] {
		t.Errorf("after the restart %v, before %v", got, want)
	}
	s.Limits.Records = 1 << 20
	s.sums()
}

// Many random offers: the store keeps its limits, the counters are right, a new foreign
// record pushes out nobody, and nothing of the region ever leaves for another record.
func TestRandomOffersToAFullStore(t *testing.T) {
	rnd := rand.New(rand.NewPCG(7, 122))
	s := newHalfStore(t, 40, 40)
	s.Limits.Bytes, s.Limits.Keys = 40000, 60
	all := append(slices.Clone(s.foreign), s.inside...)
	left, busy := 0, 0
	for step := 1; step <= 3000; step++ {
		id := all[rnd.IntN(len(all))]["issuer"].(string)
		m := s.revision(id, step, rnd.IntN(1001))
		slot := SlotOf(member(t, m))
		foreign := !s.Holder.inside(KeysOf(member(t, m)))
		before, replaced := map[string]*item{}, false
		for n, it := range s.items {
			before[n] = it
			replaced = replaced || it.Slot == slot
		}
		r := s.offer(m, testStart.Add(time.Duration(step)*time.Second))
		s.sums()
		for n, it := range before {
			if s.items[n] != nil || it.Slot == slot {
				continue
			}
			left++
			if r.Status != "kept" || foreign && !replaced || s.Holder.inside(it.Keys) || it.Own {
				t.Fatalf("step %d: %s left for a record that was %s (foreign %v, a revision %v)", step, it.Type, r.Status, foreign, replaced)
			}
		}
		if r.Status != "kept" {
			busy++
			if codeOf(r) != wwap.Busy {
				t.Fatalf("step %d: %s", step, codeOf(r))
			}
		}
		if rnd.IntN(40) == 0 { // the region changes
			own := s.own.Neighbour(0)
			s.SetRegion(&own)
			s.sums()
		}
	}
	if left < 50 || busy < 50 {
		t.Errorf("only %d left and %d were refused", left, busy)
	}
	t.Logf("%d records left, %d offers were refused", left, busy)
}
