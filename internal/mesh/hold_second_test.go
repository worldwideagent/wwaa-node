package mesh

import (
	"encoding/base64"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Tests from the first review of the store. Each one shows a fault that the
// vectors did not find.

var formSignature = []any{obj{"suite": formOnly, "key_id": placeholderKey, "value": "AAAA"}}

// formSigned gives a record the placeholder signature, with value as its text.
func formSigned(m obj, value string) obj {
	m["signatures"] = []any{obj{"suite": formOnly, "key_id": placeholderKey, "value": value}}
	return m
}

// open is openTest with a region, so that every record is a duty of the node.
func openWide(t *testing.T) *Holder {
	h := openTest(t, countAsChecked)
	h.Limits.Checks, h.Limits.AllChecks = 1<<30, 1<<30
	h.SetRegion(&Region{})
	return h
}

func codeOf(r Result) string {
	if r.Code == nil {
		return ""
	}
	return *r.Code
}

func offerFrom(h *Holder, group string, now time.Time, records ...obj) []Result {
	return h.Offer(Put{Evidence: newEvidence(), Records: records}, group, now)
}

func notice(issuer, subject, reason string, issued time.Time) obj {
	return obj{"type": "wwap.notice", "version": int64(1), "issuer": issuer, "subject": subject, "kind": "disputed", "replacement": nil,
		"applies_from": nil, "reason": reason, "issued_at": wwap.FormatInstant(issued), "signatures": formSignature}
}

func nameFor(text string) string { return wwap.RawDigest([]byte(text)) }

// MSH-039: at most 16 of the records under a key are from one issuer, also of a
// type without a slot.
func TestSecondIssuerWithoutSlot(t *testing.T) {
	h := openWide(t)
	id, subject := nameFor("critic"), nameFor("answer")
	know(t, h, id, 0)
	for i := range 40 {
		offerFrom(h, "192.0.0.0/16", testStart, notice(id, subject, "reason "+strconv.Itoa(i), testStart))
	}
	if n := len(h.index.get(KeyOf("object", subject)).of("wwap.notice")); n != issuerPlaces {
		t.Errorf("%d notices of one issuer under one object key, want %d", n, issuerPlaces)
	}
}

// And in a full key nobody gets more for asking often, also without a slot.
func TestSecondSenderWithoutSlot(t *testing.T) {
	h := openWide(t)
	h.keyPlaces = 64
	subject := nameFor("answer")
	give := func(who string, i int, group string) {
		id := nameFor(who + strconv.Itoa(i/16))
		if !h.knows(id) {
			know(t, h, id, 0)
		}
		offerFrom(h, group, testStart, notice(id, subject, who+strconv.Itoa(i), testStart))
	}
	for i := range 64 {
		give("honest", i, fmt.Sprintf("10.%d.0.0/16", i%16))
	}
	for i := range 640 {
		give("flood", i, "172.16.0.0/16")
	}
	n := count(h.index.get(KeyOf("object", subject)).of("wwap.notice"), func(it *item) bool { return it.From == "172.16.0.0/16" })
	if n > 64/senderPlaces {
		t.Errorf("one address group has %d of 64 places", n)
	}
}

// chainOf makes an identity with real signatures and n identity records. pad gives
// the number of bytes that are added to a record.
func chainOf(t testing.TB, label string, n int, pad func(i int) int) (id string, records []any, last *testKey) {
	keys := make([]*testKey, n+1)
	for i := range keys {
		keys[i] = newTestKey(t, label+" "+strconv.Itoa(i))
	}
	previous := any(nil)
	for i := range n {
		m := obj{"type": "wwap.identity", "version": int64(1), "sequence": strconv.Itoa(i), "identity": nil, "previous": previous, "keys": []any{keys[i].key},
			"threshold": int64(1), "next": next(t, keys[i+1]), "nonce": "AAAAAAAAAAAAAAAAAAAAAA", "issued_at": "2026-12-01T00:00:00Z"}
		if p := pad(i); p > 0 {
			m["extensions"] = obj{"urn:example:pad/1": strings.Repeat("x", p)}
		}
		by := []*testKey{keys[i]}
		if i > 0 {
			m["identity"] = id
			by = []*testKey{keys[i-1], keys[i]}
		}
		signWith(t, m, by...)
		if i == 0 {
			id = digestOf(t, m)
		}
		previous = digestOf(t, m)
		records = append(records, m)
	}
	return id, records, keys[n-1]
}

// A store that is nearly full takes a small identity record and not the large one
// before it. Then the chain has a hole.
func TestSecondHoleInChain(t *testing.T) {
	for _, large := range []int{0, 1} {
		t.Run(strconv.Itoa(large), func(t *testing.T) {
			h := openTest(t, wwap.Policy{})
			h.SetRegion(&Region{})
			id, chain, last := chainOf(t, "hole", 3, func(i int) int {
				if i == large {
					return 100000
				}
				return 0
			})
			h.Limits.Bytes = 100000
			ev := newEvidence()
			ev["identity_records"] = chain
			now := testStart.Add(time.Hour)
			listing := signWith(t, plainListing(id, "x", "/ops/cryo", id, testStart), last)
			r := putOne(h, listing, ev, now)
			held := []int64{}
			if p := h.parties[id]; p != nil {
				for _, it := range p.identities {
					held = append(held, it.Seq)
				}
			}
			t.Logf("%s %s, sequences held: %v", r.Status, codeOf(r), held)
			for i, n := range held {
				if n != int64(i) {
					t.Errorf("sequences %v are held", held)
					break
				}
			}
			h.Limits.Bytes = 1 << 30
			for _, name := range []string{"x", "y"} { // this went beyond the first record, or found a fork that nobody made
				r = putOne(h, signWith(t, plainListing(id, name, "/ops/cryo", id, testStart), last), ev, now)
				if r.Status == "refused" {
					t.Errorf("%s with room again: %s", name, codeOf(r))
				}
			}
		})
	}
}

// A damaged line can take an identity record out of the middle. This is no fork.
func TestSecondDamagedChain(t *testing.T) {
	dir := t.TempDir()
	open := func() *Holder {
		h, err := OpenHolder(dir, holdNode, "public", wwap.Policy{}, rand.New(rand.NewPCG(1, 2)))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := open()
	id, chain, last := chainOf(t, "damaged", 3, func(int) int { return 0 })
	ev := newEvidence()
	ev["identity_records"] = chain
	now := testStart.Add(time.Hour)
	wantResult(t, "first", putOne(h, signWith(t, plainListing(id, "x", "/ops/cryo", id, testStart), last), ev, now), "kept", "")
	at := h.items[digestOf(t, chain[1].(obj))].at
	h.Close()
	path := filepath.Join(dir, "records.jsonl")
	b, _ := os.ReadFile(path)
	b[at.off+20] ^= 1
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	h = open()
	defer h.Close()
	if h.Damaged != 1 {
		t.Fatalf("%d damaged lines", h.Damaged)
	}
	for _, name := range []string{"y", "z"} {
		m := signWith(t, plainListing(id, name, "/ops/cryo", id, testStart), last)
		wantResult(t, name+" with the whole chain", putOne(h, m, ev, now), "kept", "")
	}
}

// A new file that could not be finished must not spoil the next one.
func TestSecondAbandonedCopy(t *testing.T) {
	dir := t.TempDir()
	h, err := OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	h.Limits.Checks, h.Limits.AllChecks, h.copyFrom, h.copyStep, h.SyncEvery = 1<<30, 1<<30, 1<<14, 1<<10, -1
	id := nameFor("copy")
	know(t, h, id, 0)
	names := map[string]bool{}
	for i := range 60 {
		names[offerFrom(h, "", testStart, formSigned(plainListing(id, "stay"+strconv.Itoa(i), "/ops/t"+strconv.Itoa(i), id, testStart), "AAAA"))[0].Name] = true
	}
	broken, files := 0, h.log.cur.no
	for i := range 4000 {
		now := testStart.Add(time.Duration(i) * time.Second)
		offerFrom(h, "", now, formSigned(plainListing(id, "moves", "/ops/moves", id, now), "AAAA"))
		if h.copying != nil && broken == 0 && len(h.copying.items) < 30 {
			h.log.next.f.Close() // from now on the new file takes nothing, as on a full disk
			broken = i
		}
		if broken > 0 && h.log.cur.no > files+1 {
			break
		}
	}
	if broken == 0 || h.log.cur.no == files {
		t.Fatalf("broken at %d, file %d", broken, h.log.cur.no)
	}
	h.Close()
	h, err = OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	lost := 0
	for n := range names {
		if it := h.items[n]; it == nil {
			lost++
		}
	}
	if lost > 0 {
		t.Errorf("%d of %d records are lost", lost, len(names))
	}
}

// Limits.Bytes holds also when small records are replaced by large ones, or grow by
// signatures.
func TestSecondBytesOfNewRevisions(t *testing.T) {
	h := openWide(t)
	h.Limits.Bytes = 1 << 20
	id := nameFor("grows")
	know(t, h, id, 0)
	large := base64.RawURLEncoding.EncodeToString(make([]byte, 40000))
	for i := range 100 {
		offerFrom(h, "192.0.0.0/16", testStart, formSigned(plainListing(id, "l"+strconv.Itoa(i), "/ops/t"+strconv.Itoa(i), id, testStart), "AAAA"))
	}
	later := testStart.Add(time.Minute)
	for i := range 100 {
		offerFrom(h, "192.0.0.0/16", later, formSigned(plainListing(id, "l"+strconv.Itoa(i), "/ops/t"+strconv.Itoa(i), id, later), large))
	}
	if h.bytes > h.Limits.Bytes {
		t.Errorf("revisions: %d bytes for a limit of %d", h.bytes, h.Limits.Bytes)
	}
	if s := h.senders["192.0.0.0/16"].records; s.bytes > h.Limits.Bytes/senderPart {
		t.Errorf("one address group has %d bytes, its part is %d", s.bytes, h.Limits.Bytes/senderPart)
	}
}

func TestSecondBytesOfSignatures(t *testing.T) {
	h := openWide(t)
	h.Limits.Bytes = 1 << 20
	id := nameFor("grows")
	know(t, h, id, 0)
	large := base64.RawURLEncoding.EncodeToString(make([]byte, 40000))
	for _, value := range []string{"", large} {
		for i := range 100 {
			m := formSigned(plainListing(id, "l"+strconv.Itoa(i), "/ops/t"+strconv.Itoa(i), id, testStart), "AAAA")
			if value != "" {
				m["signatures"] = append(m["signatures"].([]any), obj{"suite": formOnly, "key_id": workingKey, "value": value})
			}
			offerFrom(h, "192.0.0.0/16", testStart, m)
		}
	}
	if h.bytes > h.Limits.Bytes {
		t.Errorf("signatures: %d bytes for a limit of %d", h.bytes, h.Limits.Bytes)
	}
}

// A mark stays for 90 days, so listings that live for a second fill the room for marks.
// One address group must not take all of it, and a revocation needs no mark.
func TestSecondMarks(t *testing.T) {
	h := openWide(t)
	h.Limits.Marks = 400
	id, other, victim := nameFor("short"), nameFor("other"), nameFor("victim")
	for _, x := range []string{id, other, victim} {
		know(t, h, x, 0)
	}
	now := testStart
	for i := range 1000 {
		now = now.Add(2 * time.Second)
		m := plainListing(id, "l"+strconv.Itoa(i), "/ops/t"+strconv.Itoa(i), id, now)
		m["expires_at"] = wwap.FormatInstant(now.Add(time.Second))
		offerFrom(h, "172.16.0.0/16", now, formSigned(m, "AAAA"))
	}
	h.Expire(now.Add(time.Minute))
	t.Logf("%d records, %d marks", h.records, len(h.marks))
	wantResult(t, "a listing from another address group", offerFrom(h, "192.0.0.0/16", now, formSigned(plainListing(other, "x", "/ops/cryo", other, now), "AAAA"))[0], "kept", "")
	h.Limits.Marks = 10 // it is full now
	revocation := obj{"type": "wwap.revocation", "version": int64(1), "identity": victim, "identity_sequence": "0", "delegation_ids": []any{"d1"},
		"effective_at": wwap.FormatInstant(now), "reason": "stolen", "signatures": formSignature}
	wantResult(t, "a revocation of a known identity", offerFrom(h, "192.0.0.0/16", now, revocation)[0], "kept", "")
}

// The wall clock shows 10 years more for one call and is then put right (MSH-031).
func TestSecondClock(t *testing.T) {
	h := openWide(t)
	h.Limits.Checks, h.Limits.AllChecks = 10, 1000
	id := nameFor("clock")
	know(t, h, id, 0)
	name := offerFrom(h, "192.0.0.0/16", testStart, formSigned(plainListing(id, "x", "/ops/cryo", id, testStart), "AAAA"))[0].Name
	wrong := testStart.Add(3650 * day)
	offerFrom(h, "192.0.0.0/16", wrong, formSigned(plainListing(id, "y", "/ops/cryo", id, wrong), "AAAA"))
	now := testStart.Add(time.Minute)
	if _, ok := h.Get(name); ok {
		t.Error("the record is returned while the clock says that it has ended")
	}
	returned(t, h, ListKey{"topic", "/ops/cryo"}, []any{}, now)
	if _, ok := h.Get(name); !ok {
		t.Error("the record is not returned after the clock was put right")
	}
	kept := 0
	for i := range 40 {
		now = now.Add(time.Minute)
		m := formSigned(plainListing(id, "l"+strconv.Itoa(i), "/ops/t"+strconv.Itoa(i), id, now), "AAAA")
		if offerFrom(h, "192.0.0.0/16", now, m)[0].Status == "kept" {
			kept++
		}
	}
	if kept != 40 {
		t.Errorf("%d of 40 new records were kept in 40 minutes, the others are BUSY", kept)
	}
}

// MSH-064: somebody else uses the key of this node.
func TestSecondAhead(t *testing.T) {
	h := openWide(t)
	know(t, h, holdNode, 0)
	mine, err := wwap.CheckRecord(formSigned(plainNode(holdNode, "https://192.0.2.1:8443", testStart), "AAAA"), "wwap.node")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Own(mine, newEvidence(), testStart); err != nil {
		t.Fatal(err)
	}
	if h.Ahead() != nil {
		t.Fatal("ahead of itself")
	}
	later := testStart.Add(time.Hour)
	r := offerFrom(h, "192.0.0.0/16", later, formSigned(plainNode(holdNode, "https://192.0.2.99:8443", later), "AAAA"))[0]
	wantResult(t, "a record of this node by somebody else", r, "kept", "")
	if h.Ahead() == nil {
		t.Error("the program is not told")
	}
}

// Listings that name an unknown node count for no network. When the node record
// comes afterwards, they do.
func TestSecondNodeRecordComesLater(t *testing.T) {
	h := openWide(t)
	h.keyPlaces = 64
	give := func(who string, i int, node, group string, now time.Time) Result {
		id := nameFor(who + strconv.Itoa(i/16))
		if !h.knows(id) {
			know(t, h, id, 0)
		}
		return offerFrom(h, group, now, formSigned(plainListing(id, "x"+strconv.Itoa(i), "/ops/cryo", node, testStart), "AAAA"))[0]
	}
	bad, now := nameFor("bad node"), testStart
	for i := range 64 {
		now = now.Add(time.Second)
		give("flood", i, bad, "172.16.0.0/16", now)
	}
	know(t, h, bad, 0)
	offerFrom(h, "172.16.0.0/16", now, formSigned(plainNode(bad, "https://172.16.0.1:8443", testStart), "AAAA"))
	honest := 0
	for i := range 48 {
		now = now.Add(time.Second)
		group := fmt.Sprintf("10.%d.0.0/16", i)
		node := nameFor("node" + strconv.Itoa(i))
		know(t, h, node, 0)
		offerFrom(h, group, now, formSigned(plainNode(node, fmt.Sprintf("https://10.%d.0.1:8443", i), testStart), "AAAA"))
		if give("honest", i, node, group, now).Status == "kept" {
			honest++
		}
	}
	n := count(h.index.get(KeyOf("topic", "/ops/cryo")).of("wwap.listing"), func(it *item) bool { return it.Nodes[0] == bad })
	if n > networkPlaces || honest < 48 {
		t.Errorf("%d listings of one address group, and %d of 48 honest ones were kept", n, honest)
	}
}

// All mailbox addresses are one address group (section 2), and a node record without an
// address must not escape the limit.
func TestSecondNodesWithoutHost(t *testing.T) {
	for _, kind := range []string{"mailbox", "none", "name"} {
		h := openWide(t)
		for i := range 40 {
			id := nameFor("node" + strconv.Itoa(i))
			know(t, h, id, 0)
			m := plainNode(id, "https://n"+strconv.Itoa(i)+".example", testStart)
			m["roles"] = []any{"directory"}
			switch kind {
			case "mailbox":
				m["at"] = []any{obj{"binding": "mailbox", "address": nameFor("box" + strconv.Itoa(i)), "pins": []any{}}}
			case "none":
				m["at"] = []any{}
			}
			offerFrom(h, "172.16.0.0/16", testStart, formSigned(m, "AAAA"))
		}
		if n := len(h.index.get(KeyOf("topic", "/wwap/directory")).of("wwap.node")); n > networkPlaces {
			t.Errorf("%s: %d node records under one topic", kind, n)
		}
	}
}

// A slot that was held for long under one topic is new under another one.
func TestSecondSlotMoves(t *testing.T) {
	h := openWide(t)
	h.keyPlaces = 8
	h.drawn = func(string) uint64 { return 5 }
	mover := nameFor("mover")
	know(t, h, mover, 0)
	node := nameFor("node")
	for i := range 8 {
		n := node + strconv.Itoa(i)
		h.insert(&item{Name: n, Type: "wwap.node", Issuer: n, Slot: n, Group: strconv.Itoa(i), Right: wwap.Forever, Pos: h.start.Next, Offered: testStart})
	}
	offerFrom(h, "", testStart, formSigned(plainListing(mover, "x", "/quiet/place", node, testStart), "AAAA"))
	now := testStart.Add(40 * day)
	k := ListKey{"topic", "/ops/cryo"}
	var honest []string
	for i := range 8 {
		it := &item{Name: "honest" + strconv.Itoa(i), Type: "wwap.listing", Issuer: strconv.Itoa(i), Slot: "slot" + strconv.Itoa(i), Nodes: []string{node + strconv.Itoa(i)},
			Keys: []ListKey{k}, Right: wwap.Forever, Pos: h.start.Next, Since: now.Add(time.Duration(i) * time.Second), Offered: now}
		h.insert(it)
		honest = append(honest, it.Name)
	}
	now = now.Add(day)
	m := plainListing(mover, "x", "/ops/cryo", node, now)
	m["nodes"] = []any{nameFor("elsewhere")}
	id := nameFor("elsewhere")
	h.insert(&item{Name: id, Type: "wwap.node", Issuer: id, Slot: id, Group: "other", Right: wwap.Forever, Pos: h.start.Next, Offered: now})
	offerFrom(h, "", now, formSigned(m, "AAAA"))
	for i, n := range honest[:h.keyPlaces/2] {
		if h.items[n] == nil {
			t.Errorf("honest listing %d of the longest held was pushed out", i)
		}
	}
	for _, it := range h.index.get(k.Key()).of("wwap.listing")[:] {
		if it.Issuer == mover {
			all := longestFirst(h.index.get(k.Key()).of("wwap.listing"), k)
			for place, x := range all[:h.keyPlaces/2] {
				if x == it {
					t.Errorf("a slot that came to this topic a moment ago counts as number %d of those held longest", place+1)
				}
			}
		}
	}
}

// A record of this node itself is always kept.
func TestSecondOwnStays(t *testing.T) {
	h := openWide(t)
	h.keyPlaces = 8
	know(t, h, holdNode, 0)
	draw := map[string]uint64{}
	h.drawn = func(slot string) uint64 {
		if strings.Contains(slot, holdNode) {
			return 99
		}
		return draw[slot]
	}
	now := testStart
	for i := range 20 {
		now = now.Add(time.Second)
		id := nameFor("n" + strconv.Itoa(i))
		know(t, h, id, 0)
		m := plainNode(id, fmt.Sprintf("https://10.%d.0.1:8443", i), testStart)
		m["roles"] = []any{"directory"}
		if i == 6 {
			own := plainNode(holdNode, "https://192.0.2.1:8443", testStart)
			own["roles"] = []any{"directory"}
			r, err := wwap.CheckRecord(formSigned(own, "AAAA"), "wwap.node")
			if err != nil {
				t.Fatal(err)
			}
			if err := h.Own(r, newEvidence(), now); err != nil {
				t.Fatal(err)
			}
		}
		offerFrom(h, fmt.Sprintf("10.%d.0.0/16", i), now, formSigned(m, "AAAA"))
	}
	if count(h.index.get(KeyOf("topic", "/wwap/directory")).of("wwap.node"), func(it *item) bool { return it.Issuer == holdNode }) != 1 {
		t.Error("the own node record was pushed out of its topic")
	}
}

// --- work that a stranger can cause ---

// heavyIdentity gives the holder an identity with n working keys, and n revocations of
// them that take effect in the future.
func heavyIdentity(t *testing.T, h *Holder, id string, n int) (keys []string) {
	know(t, h, id, 0)
	pad := base64.RawURLEncoding.EncodeToString(make([]byte, 1952))
	for i := range n {
		key := fmt.Sprintf("k%032x", i+1)
		keys = append(keys, key)
		d := obj{"type": "wwap.delegation", "version": int64(1), "delegation_id": "w" + strconv.Itoa(i), "identity": id, "identity_sequence": "0",
			"key": obj{"key_id": key, "suite": formOnly, "public_key": pad}, "purposes": []any{"mesh", "offer"}, "limits": []any{},
			"not_before": "2026-01-01T00:00:00Z", "expires_at": "2027-12-01T00:00:00Z", "signatures": formSignature}
		r := obj{"type": "wwap.revocation", "version": int64(1), "identity": id, "identity_sequence": "0", "delegation_ids": []any{"w" + strconv.Itoa(i)},
			"effective_at": "2027-11-01T00:00:00Z", "reason": "planned", "signatures": formSignature}
		for _, m := range []obj{d, r} {
			rec := member(t, m)
			raw, _ := wwap.Canonical(m)
			it := h.newItem(rec, raw, "", testStart)
			it.Right = wwap.Forever
			if err := h.commit(&change{Add: it}, raw, false); err != nil {
				t.Fatal(err)
			}
		}
	}
	return keys
}

// Records of one identity with many working keys: each new revocation looks at all of
// them again.
func TestSecondWorkOfRevocation(t *testing.T) {
	h := openWide(t)
	id := nameFor("heavy")
	keys := heavyIdentity(t, h, id, 200)
	for i := range 600 {
		m := plainListing(id, "l"+strconv.Itoa(i), "/ops/t"+strconv.Itoa(i), id, testStart)
		m["signatures"] = []any{obj{"suite": formOnly, "key_id": keys[i%len(keys)], "value": "AAAA"}}
		if r := offerFrom(h, "", testStart, m)[0]; i == 0 {
			wantResult(t, "listing", r, "kept", "")
		}
	}
	m := obj{"type": "wwap.revocation", "version": int64(1), "identity": id, "identity_sequence": "0", "delegation_ids": []any{"nothing"},
		"effective_at": "2027-11-01T00:00:00Z", "reason": "work", "signatures": formSignature}
	start := cpuTime()
	wantResult(t, "revocation", offerFrom(h, "192.0.0.0/16", testStart, m)[0], "kept", "")
	used := cpuTime() - start
	t.Logf("one revocation of an identity with 200 working keys and 600 listings: %v", used)
	if used > 100*time.Millisecond {
		t.Error("too much work")
	}
}

// Whoever makes the holder read much evidence pays for it, also when no signature is
// checked in the end.
func TestSecondWorkIsCounted(t *testing.T) {
	h := openWide(t)
	h.Limits.Checks, h.Limits.AllChecks = 2000, 20000
	id := nameFor("heavy")
	heavyIdentity(t, h, id, 400)
	var used time.Duration
	busy := 0
	for i := range 400 {
		m := plainListing(id, "l"+strconv.Itoa(i), "/ops/cryo", id, testStart)
		m["signatures"] = []any{obj{"suite": formOnly, "key_id": "k22222222222222222222222222222222", "value": "AAAA"}}
		start := cpuTime()
		r := offerFrom(h, "192.0.0.0/16", testStart, m)[0]
		used += cpuTime() - start
		if codeOf(r) == wwap.Busy {
			busy++
		}
		if used > 5*time.Second {
			t.Logf("stopped after %d", i+1)
			break
		}
	}
	t.Logf("%v of work for records with a foreign signature, %d of them BUSY", used, busy)
	if busy == 0 {
		t.Error("this work has no limit")
	}
}

// Size, encoding and structure are checked before the rate (MSH-023), so nobody pays
// for them. They must therefore be quick for every record.
func TestSecondWorkOfForm(t *testing.T) {
	id := nameFor("form")
	listing := func(member string, v any) obj {
		m := formSigned(plainListing(id, "x", "/ops/cryo", id, testStart), "AAAA")
		m[member] = v
		return m
	}
	many := func(n int, f func(i int) any) (out []any) {
		for i := range n {
			out = append(out, f(i))
		}
		return out
	}
	deep := any(int64(1))
	for range 14 {
		inside := deep
		deep = many(2, func(int) any { return inside })
	}
	long := strings.Repeat("k", 250000)
	for name, m := range map[string]obj{
		"a long kind":       listing("kind", long),
		"a kind of words":   listing("kind", strings.Repeat("k-", 125000)+"k"),
		"no kind":           listing("kind", long+"!"),
		"a wrong member":    listing("withdrawn", long),
		"availability":      listing("availability", many(120000, func(i int) any { return int64(i % 10) })),
		"nested extensions": listing("extensions", obj{"urn:example:deep/1": deep}),
		"many topics":       listing("topics", many(20000, func(i int) any { return "/a/" + strconv.Itoa(i) })),
		"a long summary":    listing("summary", strings.Repeat("\u00e9", 125000)),
		"many subjects": {"type": "wwap.witness", "version": int64(1), "issuer": id, "witness_id": "w", "subjects": many(1000, func(i int) any { return nameFor(strconv.Itoa(i)) }),
			"recorded_at": wwap.FormatInstant(testStart), "signatures": formSignature},
		"many ended names": {"type": "wwap.revocation", "version": int64(1), "identity": id, "identity_sequence": "0",
			"delegation_ids": many(30000, func(i int) any { return strconv.Itoa(i) }), "effective_at": wwap.FormatInstant(testStart), "reason": "r", "signatures": formSignature},
	} {
		raw, err := wwap.Canonical(m)
		if err != nil {
			t.Fatal(err)
		}
		least := time.Hour
		var result error
		for range 5 {
			start := cpuTime()
			_, _, _, result = parsePublic(m)
			least = min(least, cpuTime()-start)
		}
		each := float64(least.Nanoseconds()) / float64(len(raw))
		t.Logf("%-18s %6d bytes, %8v, %5.1f ns for a byte, %.60v", name, len(raw), least, each, result)
		if each > 200 {
			t.Errorf("%s: too much work", name)
		}
	}
}

// One issuer with many copies of files: a look for its node record goes through all.
func TestSecondWorkOfManyRecords(t *testing.T) {
	h := openWide(t)
	h.Limits.Records = 1 << 20
	id := nameFor("many")
	know(t, h, id, 0)
	const n = 60000
	for i := range n {
		name := "held" + strconv.Itoa(i)
		h.insert(&item{Name: name, Type: "wwap.held", Issuer: id, Slot: name, Keys: []ListKey{{"object", name}}, Right: wwap.Forever, Pos: h.start.Next,
			Expires: testStart.Add(time.Hour), Offered: testStart, Since: testStart})
	}
	start := cpuTime()
	for range 1000 {
		h.newest(id, "wwap.node", testStart)
	}
	look := (cpuTime() - start) / 1000
	start = cpuTime()
	h.Expire(testStart.Add(2 * time.Hour))
	end := cpuTime() - start
	t.Logf("%d records of one issuer: %v to look for its node record, %v to drop them all", n, look, end)
	if look > 20*time.Microsecond || end > 2*time.Second {
		t.Error("too much work")
	}
}

// The texts of a listing do not stay in memory, whatever a stranger writes there.
func TestSecondMemory(t *testing.T) {
	h := openWide(t)
	id := nameFor("memory")
	know(t, h, id, 0)
	facts := obj{}
	for i := range 32 {
		facts["urn:example:"+strings.Repeat("a", 200)+strconv.Itoa(i)] = strings.Repeat("\U0001F600", 256)
	}
	const n = 400
	before := heapNow()
	for i := range n {
		m := plainListing(id, "l"+strconv.Itoa(i), "/ops/t"+strconv.Itoa(i), id, testStart)
		m["kind"], m["facts"] = strings.Repeat("k", 100000), facts
		wantResult(t, "listing", offerFrom(h, "", testStart, formSigned(m, "AAAA"))[0], "kept", "")
	}
	h.log.flush()
	each := (heapNow() - before) / n
	t.Logf("%d bytes of memory for a listing with %d bytes", each, h.bytes/n)
	if each > 16384 {
		t.Error("the texts are kept in memory")
	}
}

func heapNow() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// --- rights ---

// A new delegation for the same working key prolongs the right of its records.
func TestSecondRightComesBack(t *testing.T) {
	h := openWide(t)
	id := nameFor("renews")
	know(t, h, id, 0)
	working := wwap.KeyID(formOnly, []byte{0, 0, 1})
	delegation := func(name, from, to string) obj {
		return obj{"type": "wwap.delegation", "version": int64(1), "delegation_id": name, "identity": id, "identity_sequence": "0",
			"key": obj{"key_id": working, "suite": formOnly, "public_key": "AAAB"}, "purposes": []any{"offer"}, "limits": []any{},
			"not_before": from, "expires_at": to, "signatures": formSignature}
	}
	give := func(m, d obj, now time.Time) Result {
		ev := newEvidence()
		if d != nil {
			ev["delegations"] = []any{d}
		}
		return h.Offer(Put{Evidence: ev, Records: []map[string]any{m}}, "192.0.0.0/16", now)[0]
	}
	listing := plainListing(id, "x", "/ops/cryo", id, testStart)
	listing["signatures"] = []any{obj{"suite": formOnly, "key_id": working, "value": "AAAA"}}
	wantResult(t, "listing", give(listing, delegation("a", "2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z"), testStart), "kept", "")
	topic := ListKey{"topic", "/ops/cryo"}
	january := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	if n := len(returned(t, h, topic, []any{"wwap.listing"}, january)); n != 0 {
		t.Errorf("%d listings after the end of the delegation", n)
	}
	give(listing, delegation("b", "2026-12-20T00:00:00Z", "2027-06-01T00:00:00Z"), january)
	if n := len(returned(t, h, topic, []any{"wwap.listing"}, january)); n != 1 {
		t.Errorf("%d listings after it was offered again with a new delegation", n)
	}
	// A delegation that is offered alone does the same, before the old one ends.
	wantResult(t, "delegation", offerFrom(h, "192.0.0.0/16", january, delegation("c", "2026-12-20T00:00:00Z", "2027-08-01T00:00:00Z"))[0], "kept", "")
	if it := h.items[digestOf(t, listing)]; it == nil || it.Right.Month() != time.August {
		t.Errorf("the right of the listing ends at %v", it)
	}
}

// MSH-007: also a full store stops returning what a newer identity record or a
// revocation took the right from.
func TestSecondFullStoreAndRights(t *testing.T) {
	h := openTest(t, wwap.Policy{})
	h.SetRegion(&Region{})
	now := testStart.Add(time.Hour)
	anna, ben := newPerson(t, "anna"), newPerson(t, "ben")
	for _, p := range []*person{anna, ben} {
		wantResult(t, "listing", putOne(h, signWith(t, plainListing(p.id, "x", "/ops/cryo", holdNode, testStart), p.work), p.evidence(true), now), "kept", "")
	}
	h.Limits.Records = h.records
	r := putOne(h, anna.rotate(t), newEvidence(), now)
	t.Logf("identity record: %s %s", r.Status, codeOf(r))
	r = putOne(h, ben.revoke(t, wwap.FormatInstant(now)), newEvidence(), now)
	t.Logf("revocation: %s %s", r.Status, codeOf(r))
	if n := len(returned(t, h, ListKey{"topic", "/ops/cryo"}, []any{"wwap.listing"}, now)); n != 0 {
		t.Errorf("%d listings are still returned", n)
	}
	// And the old key does not come back because the holder had no room for the news.
	r = putOne(h, signWith(t, plainListing(anna.id, "x", "/ops/cryo", holdNode, now), anna.work), anna.evidence(true), now)
	if r.Status != "refused" {
		t.Errorf("a new listing by the old key: %s", r.Status)
	}
}

// MSH-006: both records of a contradiction are kept, also in a full store.
func TestSecondFullStoreAndContradiction(t *testing.T) {
	h := openWide(t)
	id := nameFor("twice")
	know(t, h, id, 0)
	k := ListKey{"topic", "/ops/cryo"}
	twice := func(slot string) {
		second := formSigned(plainListing(id, slot, "/ops/cryo", id, testStart), "AAAA")
		second["title"] = "something else"
		wantResult(t, "second "+slot, offerFrom(h, "192.0.0.0/16", testStart, second)[0], "refused", wwap.NotCurrent)
		if !h.marks["wwap.listing "+id+" "+slot].Contradicted() {
			t.Errorf("the holder forgot the contradiction in slot %s", slot)
		}
	}
	for _, slot := range []string{"x", "y"} {
		offerFrom(h, "192.0.0.0/16", testStart, formSigned(plainListing(id, slot, "/ops/cryo", id, testStart), "AAAA"))
	}
	h.Limits.Records = 32 // two places are for the urgent
	for h.records < 30 {
		know(t, h, nameFor("other"+strconv.Itoa(h.records)), 0)
	}
	wantResult(t, "a new listing", offerFrom(h, "192.0.0.0/16", testStart, formSigned(plainListing(id, "z", "/ops/cryo", id, testStart), "AAAA"))[0], "refused", wwap.Busy)
	twice("x")
	if n := len(returned(t, h, k, []any{"wwap.listing"}, testStart)); n != 3 {
		t.Errorf("%d of the three records are returned", n)
	}
	h.Limits.Records = h.records // now nothing at all has room
	twice("y")
	if h.Current(id, "wwap.listing", testStart) != nil {
		t.Error("a record of a contradiction is used")
	}
}

// --- keys and answers ---

func TestSecondKeys(t *testing.T) {
	m := plainNode(nameFor("n"), "https://192.0.2.1", testStart)
	m["roles"] = []any{"a.b", "directory", "https://example.org/role", strings.Repeat("r", 64)}
	if keys := KeysOf(member(t, formSigned(m, "AAAA"))); len(keys) != 2 {
		t.Errorf("a role that makes no topic of MSH-011 has a key: %.300v", keys)
	}
	book := nameFor("book")
	turn := member(t, obj{"type": "wwap.turn", "version": int64(1), "book": book})
	if keys := KeysOf(turn); len(keys) != 1 || keys[0] != (ListKey{"object", book}) {
		t.Errorf("the keys of a turn: %v", keys)
	}
}

// A node with 8 addresses is a good node record. An address list in `near` has 1 to 4.
func TestSecondNear(t *testing.T) {
	h := openWide(t)
	var at []Address
	for i := range 8 {
		at = append(at, Address{"https", "https://192.0.2." + strconv.Itoa(i+1)})
	}
	found, _, _, err := h.Find(searchFor(t, "/0", []any{}, 64, testStart), "", []Peer{{ID: nameFor("a"), At: at}, {ID: nameFor("b")}}, true, testStart)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wwap.CheckRecord(found, "wwap.found"); err != nil {
		t.Errorf("the answer is refused by everybody: %v", err)
	}
}

// A change that could not be written is not done, now and after a new start.
func TestSecondDiskFull(t *testing.T) {
	dir := t.TempDir()
	h, err := OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	h.SyncEvery = -1
	id := nameFor("disk")
	know(t, h, id, 0)
	h.log.flush()
	good := h.log.cur.f
	h.log.cur.f, _ = os.Open(filepath.Join(dir, "records.jsonl")) // reading works, writing does not
	large := base64.RawURLEncoding.EncodeToString(make([]byte, 49000))
	for i := range 80 {
		r, err := wwap.CheckRecord(formSigned(plainListing(id, "l"+strconv.Itoa(i), "/ops/cryo", id, testStart), large), "wwap.listing")
		if err != nil {
			t.Fatal(err)
		}
		if h.Own(r, newEvidence(), testStart) == nil {
			t.Fatal("this was reported as kept")
		}
	}
	if n := len(h.log.cur.buf); n > 4*bufMost {
		t.Errorf("%d bytes wait for the disk", n)
	}
	h.log.cur.f.Close()
	h.log.cur.f = good
	if err := h.log.flush(); err != nil {
		t.Fatal(err)
	}
	before := h.records
	h.Close()
	if h, err = OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, 2))); err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if h.records != before || h.Damaged > 0 {
		t.Errorf("%d records before and %d after the new start, %d damaged lines", before, h.records, h.Damaged)
	}
}

// TestSecondFloodFirst measures what the rules of MSH-039 allow to somebody who comes
// first: listings that name the nodes of others, which nobody has to agree to. One half
// of the key stays with those that are held longest.
func TestSecondFloodFirst(t *testing.T) {
	h := openWide(t)
	h.keyPlaces = 256
	const networks = 64
	give := func(who string, i int, group string, now time.Time) Result {
		id, node, network := nameFor(who+strconv.Itoa(i/16)), nameFor("node"+strconv.Itoa(i%networks)), fmt.Sprintf("10.%d.0.0/16", i%networks)
		if !h.knows(id) {
			know(t, h, id, 0)
		}
		if h.newest(node, "wwap.node", now) == nil {
			know(t, h, node, 0)
			offerFrom(h, network, now, formSigned(plainNode(node, fmt.Sprintf("https://10.%d.0.1:8443", i%networks), testStart), "AAAA"))
		}
		if group == "" {
			group = network
		}
		return offerFrom(h, group, now, formSigned(plainListing(id, who+strconv.Itoa(i), "/ops/cryo", node, testStart), "AAAA"))[0]
	}
	now := testStart
	for i := range h.keyPlaces {
		now = now.Add(time.Second)
		give("flood", i, "172.16.0.0/16", now)
	}
	for i := range 4 * h.keyPlaces {
		now = now.Add(time.Second)
		give("honest", i, "", now)
	}
	list := h.index.get(KeyOf("topic", "/ops/cryo")).of("wwap.listing")
	bad := count(list, func(it *item) bool { return it.From == "172.16.0.0/16" })
	t.Logf("of %d places a flood that came first keeps %d after %d honest offers", len(list), bad, 4*h.keyPlaces)
	if bad > h.keyPlaces*3/4 || len(list) != h.keyPlaces {
		t.Error("the random half does not reach the honest ones")
	}
}

// --- limits for one identity and for memory ---

// The evidence of one identity is read whole for each message about it.
func TestSecondEvidenceOfOne(t *testing.T) {
	h := openWide(t)
	id := nameFor("much")
	know(t, h, id, 0)
	pad := func(m obj, i int) obj {
		m["extensions"] = obj{"urn:example:pad/1": strings.Repeat("x", 200000) + strconv.Itoa(i)}
		return m
	}
	var last Result
	for i := range 40 {
		last = offerFrom(h, "", testStart, pad(obj{"type": "wwap.delegation", "version": int64(1), "delegation_id": "w" + strconv.Itoa(i), "identity": id, "identity_sequence": "0",
			"key":      obj{"key_id": wwap.KeyID(formOnly, []byte{0, 1, byte(i)}), "suite": formOnly, "public_key": base64.RawURLEncoding.EncodeToString([]byte{0, 1, byte(i)})},
			"purposes": []any{"offer"}, "limits": []any{}, "not_before": "2026-12-01T00:00:00Z", "expires_at": "2027-06-01T00:00:00Z", "signatures": formSignature}, i))[0]
	}
	wantResult(t, "the last of 8 MB of delegations", last, "refused", wwap.Busy)
	wantResult(t, "a revocation after them", offerFrom(h, "", testStart, obj{"type": "wwap.revocation", "version": int64(1), "identity": id, "identity_sequence": "0",
		"delegation_ids": []any{"w1"}, "effective_at": wwap.FormatInstant(testStart), "reason": "stolen", "signatures": formSignature})[0], "kept", "")
	size := int64(0)
	for _, l := range h.parties[id].evidence() {
		for _, it := range l {
			size += it.Size
		}
	}
	if size > identityBytes {
		t.Errorf("%d bytes of evidence of one identity", size)
	}
}

// Places under keys are in memory, and one listing can have 29 of them.
func TestSecondKeysAreCounted(t *testing.T) {
	h := openWide(t)
	h.Limits.Keys = 1600
	busy := 0
	for i := range 200 {
		id := nameFor("keys" + strconv.Itoa(i/10))
		if !h.knows(id) {
			know(t, h, id, 0)
		}
		m := plainListing(id, "l"+strconv.Itoa(i), "", id, testStart)
		var topics []any
		for k := range 4 {
			topics = append(topics, strings.Repeat("/"+strconv.Itoa(k)+"-"+strconv.Itoa(i), 8))
		}
		m["topics"] = topics
		if r := offerFrom(h, "192.0.0.0/16", testStart, formSigned(m, "AAAA"))[0]; codeOf(r) == wwap.Busy {
			busy++
		} else if n := len(h.items[r.Name].Keys); i == 0 && n != 29 {
			t.Errorf("%d keys for one listing", n)
		}
	}
	if n := h.senders["192.0.0.0/16"].records.keys; n > 400 || busy == 0 {
		t.Errorf("one address group has %d of 1600 places, %d listings were refused", n, busy)
	}
	places := 0
	for _, it := range h.items {
		places += len(it.Keys)
	}
	if places != h.keys {
		t.Errorf("counted %d places, have %d", places, h.keys)
	}
}

// What the holder must allow an honest neighbour that brings the records of others.
func TestSecondHonestRate(t *testing.T) {
	h := openTest(t, wwap.Policy{})
	h.SetRegion(&Region{})
	now, kept := testStart.Add(time.Hour), 0
	const people, each = 100, 4
	for i := range people {
		p := newPerson(t, "rate"+strconv.Itoa(i))
		for k := range each {
			m := signWith(t, plainListing(p.id, "x"+strconv.Itoa(k), "/ops/t"+strconv.Itoa(i), holdNode, testStart), p.work)
			if putOne(h, m, p.evidence(true), now).Status == "kept" {
				kept++
			}
		}
	}
	left := h.checks["192.0.2.0/24"]
	for name, b := range h.checks {
		if name != everybody {
			left = b
		}
	}
	used := float64(h.Limits.Checks) - left.left
	t.Logf("%d records of %d identities were kept for %.0f of %d", kept, people, used, h.Limits.Checks)
	if kept != people*each || used > 5*people*each {
		t.Error("honest records cost too much")
	}
}

// MSH-064 for a key change that this node did not make.
func TestSecondAheadByKeyChange(t *testing.T) {
	p := newPerson(t, "node")
	h, err := OpenHolder(t.TempDir(), p.id, "public", wwap.Policy{}, rand.New(rand.NewPCG(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	now := testStart.Add(time.Hour)
	mine := signWith(t, plainNode(p.id, "https://192.0.2.1:8443", testStart), p.work)
	r, err := wwap.CheckRecord(mine, "wwap.node")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Own(r, p.evidence(true), now); err != nil {
		t.Fatal(err)
	}
	wantResult(t, "the same record again", putOne(h, mine, p.evidence(true), now), "known", "")
	if h.Ahead() != nil {
		t.Fatal("ahead of itself")
	}
	putOne(h, p.rotate(t), newEvidence(), now)
	if h.Ahead() == nil {
		t.Error("the program is not told")
	}
}

// A second signature by another working key is kept with the delegation that it needs.
func TestSecondJoinKeepsEvidence(t *testing.T) {
	h := openWide(t)
	id := nameFor("joins")
	know(t, h, id, 0)
	working := wwap.KeyID(formOnly, []byte{0, 0, 2})
	m := formSigned(plainListing(id, "x", "/ops/cryo", id, testStart), "AAAA")
	name := offerFrom(h, "", testStart, m)[0].Name
	m["signatures"] = append(m["signatures"].([]any), obj{"suite": formOnly, "key_id": working, "value": "AAAA"})
	ev := newEvidence()
	ev["delegations"] = []any{obj{"type": "wwap.delegation", "version": int64(1), "delegation_id": "two", "identity": id, "identity_sequence": "0",
		"key": obj{"key_id": working, "suite": formOnly, "public_key": "AAAC"}, "purposes": []any{"offer"}, "limits": []any{},
		"not_before": "2026-12-01T00:00:00Z", "expires_at": "2027-06-01T00:00:00Z", "signatures": formSignature}}
	h.Offer(Put{Evidence: ev, Records: []map[string]any{m}}, "", testStart)
	it := h.items[name]
	if len(it.Sigs) != 2 {
		t.Fatalf("signatures by %v", it.Sigs)
	}
	if !slices.ContainsFunc(h.needed(it), func(e *item) bool { return e.Working == working }) {
		t.Error("nobody can check the second signature, because its delegation is missing")
	}
}

// --- what anybody can send ---

// Broken, mixed and repeated messages do not stop the program, and leave the counters
// of the holder right. HOLD_SECONDS and HOLD_SEED make it longer and different.
func TestSecondMutations(t *testing.T) {
	h := openWide(t)
	seconds, seed := number("HOLD_SECONDS", 3), number("HOLD_SEED", 3)
	rnd := rand.New(rand.NewPCG(uint64(seed), 4))
	people := []string{nameFor("m0"), nameFor("m1")}
	for _, id := range people {
		know(t, h, id, 0)
	}
	_, chain, _ := chainOf(t, "mutations", 3, func(int) int { return 0 })
	bases := []obj{formSigned(plainListing(people[0], "x", "/ops/cryo", people[1], testStart), "AAAA"),
		formSigned(plainNode(people[1], "https://192.0.2.1:8443", testStart), "AAAA"), notice(people[0], nameFor("s"), "r", testStart),
		{"type": "wwap.revocation", "version": int64(1), "identity": people[0], "identity_sequence": "0", "delegation_ids": []any{"d1"},
			"effective_at": "2027-01-01T00:00:00Z", "reason": "r", "signatures": formSignature}}
	for _, r := range chain {
		bases = append(bases, r.(obj))
	}
	values := []any{nil, true, int64(-1), int64(1 << 53), "", "0", "99999999999999999999999999", "/", "//", strings.Repeat("a", 70), []any{}, obj{}, []any{nil}, "shake256-512:", people[0]}
	seen := map[string]int{}
	end := time.Now().Add(time.Duration(seconds) * time.Second)
	n := 0
	for ; time.Now().Before(end); n++ {
		pick := func() any {
			var v any = clone(bases[rnd.IntN(len(bases))])
			for range rnd.IntN(3) {
				spoil(rnd, v, values)
			}
			return v
		}
		ev := obj{"identity_records": []any{}, "delegations": []any{}, "revocations": []any{}}
		for name := range ev {
			for range rnd.IntN(4) {
				ev[name] = append(ev[name].([]any), pick())
			}
		}
		body := obj{"evidence": ev, "records": []any{pick(), pick()}, "objects": []any{"AAAA"}, "receipt": false}
		if rnd.IntN(10) == 0 {
			spoil(rnd, body, values)
		}
		now := testStart.Add(time.Duration(rnd.IntN(200)) * day / 2)
		p, err := ParsePut(body)
		if err != nil {
			seen["body "+wwap.CodeOf(err)]++
			continue
		}
		for _, r := range h.Offer(p, "192.0.0.0/16", now) {
			seen[r.Status+" "+codeOf(r)]++
		}
		if rnd.IntN(20) == 0 {
			h.Expire(now)
		}
		q := searchFor(t, "/0", []any{}, 16, now)
		found, with, evidence, err := h.Find(q, "", nil, true, now)
		if err != nil {
			t.Fatal(err)
		}
		list := make([]any, len(with))
		for i, x := range with {
			list[i] = any(x)
		}
		reply := any(obj{"record": found, "with": list, "evidence": evidence})
		if rnd.IntN(4) > 0 {
			spoil(rnd, reply, values)
		}
		if m, ok := reply.(obj); ok {
			_, err := CheckAnswer(q, holdNode, clone(m).(obj), h, now)
			seen["answer "+wwap.CodeOf(err)]++
		}
	}
	t.Logf("%d messages: %v", n, seen)
	records, keys := 0, 0
	for _, it := range h.items {
		if it.Type != "" {
			records, keys = records+1, keys+len(it.Keys)
		}
	}
	if records != h.records || keys != h.keys {
		t.Errorf("counted %d records and %d keys, have %d and %d", records, keys, h.records, h.keys)
	}
	if seen["kept "] == 0 || seen["answer "] == 0 || len(seen) < 8 {
		t.Error("the messages do not reach the holder")
	}
}

func clone(v any) any {
	switch x := v.(type) {
	case obj:
		out := obj{}
		for k, e := range x {
			out[k] = clone(e)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = clone(e)
		}
		return out
	}
	return v
}

// spoil changes one place inside a value.
func spoil(rnd *rand.Rand, v any, values []any) {
	for {
		var in any
		var put func(any)
		switch x := v.(type) {
		case obj:
			if len(x) == 0 {
				return
			}
			names := slices.Sorted(maps.Keys(x))
			k := names[rnd.IntN(len(names))]
			if rnd.IntN(12) == 0 {
				delete(x, k)
				return
			}
			in, put = x[k], func(e any) { x[k] = e }
		case []any:
			if len(x) == 0 {
				return
			}
			i := rnd.IntN(len(x))
			in, put = x[i], func(e any) { x[i] = e }
		default:
			return
		}
		switch in.(type) {
		case obj, []any:
			if rnd.IntN(5) > 0 {
				v = in
				continue
			}
		}
		put(clone(values[rnd.IntN(len(values))]))
		return
	}
}

func number(name string, otherwise int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return otherwise
}
