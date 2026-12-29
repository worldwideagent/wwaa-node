package mesh

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"crypto/sha3"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// --- signed records for the tests ---

type testKey struct {
	id     string
	key    obj
	secret *mldsa.PrivateKey
}

func newTestKey(t testing.TB, label string) *testKey {
	t.Helper()
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), sha3.SumSHAKE256([]byte("test key "+label), mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	public := k.PublicKey().Bytes()
	id := wwap.KeyID("ml-dsa-65", public)
	return &testKey{id, obj{"key_id": id, "suite": "ml-dsa-65", "public_key": base64.RawURLEncoding.EncodeToString(public)}, k}
}

func signWith(t testing.TB, m obj, keys ...*testKey) obj {
	t.Helper()
	delete(m, "signatures")
	p, err := wwap.SignedBytes(fmt.Sprintf("%v/%v", m["type"], m["version"]), m)
	if err != nil {
		t.Fatal(err)
	}
	sigs := []any{}
	for _, k := range keys {
		v, err := k.secret.SignDeterministic(p, &mldsa.Options{})
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, obj{"suite": "ml-dsa-65", "key_id": k.id, "value": base64.RawURLEncoding.EncodeToString(v)})
	}
	m["signatures"] = sigs
	return m
}

// person is an identity with one identity key for each sequence and a working key.
type person struct {
	id         string
	keys       []*testKey
	work       *testKey
	first, d1  obj
	identities []any
}

var testStart = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

func next(t testing.TB, k *testKey) obj {
	d, err := wwap.KeySetDigest([]any{k.key}, 1)
	if err != nil {
		t.Fatal(err)
	}
	return obj{"keys_digest": d, "threshold": int64(1)}
}

func newPerson(t testing.TB, label string) *person {
	p := &person{work: newTestKey(t, label+" work"), keys: []*testKey{newTestKey(t, label+" 0"), newTestKey(t, label+" 1"), newTestKey(t, label+" 2")}}
	p.first = signWith(t, obj{"type": "wwap.identity", "version": int64(1), "sequence": "0", "identity": nil, "previous": nil, "keys": []any{p.keys[0].key},
		"threshold": int64(1), "next": next(t, p.keys[1]), "nonce": "AAAAAAAAAAAAAAAAAAAAAA", "issued_at": "2026-12-01T00:00:00Z"}, p.keys[0])
	p.id = digestOf(t, p.first)
	p.identities = []any{p.first}
	p.d1 = signWith(t, obj{"type": "wwap.delegation", "version": int64(1), "delegation_id": "d1", "identity": p.id, "identity_sequence": "0", "key": p.work.key,
		"purposes": []any{"mesh", "offer"}, "limits": []any{}, "not_before": "2026-12-01T00:00:00Z", "expires_at": "2027-06-01T00:00:00Z"}, p.keys[0])
	return p
}

func digestOf(t testing.TB, m obj) string {
	d, err := wwap.RecordDigest(m)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// rotate gives the second identity record.
func (p *person) rotate(t testing.TB) obj {
	return signWith(t, obj{"type": "wwap.identity", "version": int64(1), "sequence": "1", "identity": p.id, "previous": digestOf(t, p.first), "keys": []any{p.keys[1].key},
		"threshold": int64(1), "next": next(t, p.keys[2]), "nonce": "AAAAAAAAAAAAAAAAAAAAAA", "issued_at": "2026-12-10T00:00:00Z"}, p.keys[0], p.keys[1])
}

func (p *person) revoke(t testing.TB, at string) obj {
	return signWith(t, obj{"type": "wwap.revocation", "version": int64(1), "identity": p.id, "identity_sequence": "0", "delegation_ids": []any{"d1"},
		"effective_at": at, "reason": "stolen"}, p.keys[0])
}

func (p *person) evidence(withDelegation bool) obj {
	e := newEvidence()
	e["identity_records"] = slices.Clone(p.identities)
	if withDelegation {
		e["delegations"] = []any{p.d1}
	}
	return e
}

func bothEvidence(a, b obj) obj {
	e := newEvidence()
	for _, k := range evidenceOrder {
		e[k] = append(slices.Clone(a[k].([]any)), b[k].([]any)...)
	}
	return e
}

func plainListing(issuer, name, topic, node string, issued time.Time) obj {
	return obj{"type": "wwap.listing", "version": int64(1), "issuer": issuer, "listing_id": name, "topics": []any{topic}, "kind": "assistance",
		"title": "Help " + name, "summary": "", "nodes": []any{node}, "manifest": nil, "price": nil, "payment": []any{}, "availability": "open",
		"languages": []any{}, "places": []any{}, "evidence": []any{}, "facts": obj{}, "revision": strconv.FormatInt(issued.Unix(), 10), "withdrawn": false,
		"issued_at": wwap.FormatInstant(issued), "expires_at": wwap.FormatInstant(issued.Add(90 * day))}
}

func plainNode(issuer, address string, issued time.Time) obj {
	return obj{"type": "wwap.node", "version": int64(1), "issuer": issuer, "mesh": "public",
		"at": []any{obj{"binding": "https", "address": address, "pins": []any{}}}, "region": "/0", "listed": true, "roles": []any{}, "profiles": []any{"wwap:mesh-node/1"},
		"log_days": int64(0), "place": nil, "revision": strconv.FormatInt(issued.Unix(), 10), "withdrawn": false,
		"issued_at": wwap.FormatInstant(issued), "expires_at": wwap.FormatInstant(issued.Add(90 * day))}
}

func putOne(h *Holder, r, evidence obj, now time.Time) Result {
	return h.Offer(Put{Evidence: evidence, Records: []map[string]any{r}}, "192.0.0.0/16", now)[0]
}

func wantResult(t testing.TB, what string, r Result, status, code string) {
	t.Helper()
	have := ""
	if r.Code != nil {
		have = *r.Code
	}
	if r.Status != status || have != code {
		t.Errorf("%s: %s %s, want %s %s", what, r.Status, have, status, code)
	}
}

func searchFor(t testing.TB, region string, types []any, limit int64, now time.Time) *wwap.Record {
	q, err := wwap.CheckRecord(obj{"type": "wwap.find", "version": int64(1), "issuer": nil, "audience": nil, "mesh": "public", "region": region, "types": types,
		"after": nil, "limit": limit, "bytes": int64(262144), "wait": int64(0), "sign": false, "nonce": "AAAAAAAAAAAAAAAAAAAAAA", "issued_at": wwap.FormatInstant(now)}, "wwap.find")
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func returned(t testing.TB, h *Holder, k ListKey, types []any, now time.Time) []any {
	found, _, _, err := h.Find(searchFor(t, OfKey(k.Key()).String(), types, 256, now), "", nil, true, now)
	if err != nil {
		t.Fatal(err)
	}
	return namesOf(found)
}

// TestHoldEvidence follows records with real signatures through a change of keys, a
// revocation, spoiled copies and a new start.
func TestHoldEvidence(t *testing.T) {
	dir := t.TempDir()
	open := func() *Holder {
		h, err := OpenHolder(dir, holdNode, "public", wwap.Policy{}, rand.New(rand.NewPCG(3, 4)))
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := open()
	anna, ben := newPerson(t, "anna"), newPerson(t, "ben")
	now := testStart.Add(time.Hour)
	topic, listings := ListKey{"topic", "/ops/cryo"}, []any{"wwap.listing"}
	pumps := signWith(t, plainListing(anna.id, "pumps", "/ops/cryo", holdNode, testStart), anna.work)
	valves := signWith(t, plainListing(ben.id, "valves", "/ops/cryo", holdNode, testStart), ben.work)

	wantResult(t, "without evidence", putOne(h, pumps, newEvidence(), now), "refused", wwap.EvidenceMissing)
	wantResult(t, "without the delegation", putOne(h, pumps, anna.evidence(false), now), "refused", wwap.EvidenceMissing)

	// A fault in the evidence of ben refuses only the record of ben.
	bad := ben.evidence(true)
	spoiled := obj{}
	for k, v := range ben.d1 {
		spoiled[k] = v
	}
	spoiled["delegation_id"] = "d2"
	bad["delegations"] = []any{spoiled}
	got := h.Offer(Put{Evidence: bothEvidence(anna.evidence(true), bad), Records: []map[string]any{pumps, valves}}, "192.0.0.0/16", now)
	wantResult(t, "good evidence", got[0], "kept", "")
	wantResult(t, "bad evidence", got[1], "refused", wwap.SignatureInvalid)
	wantResult(t, "afterwards", putOne(h, valves, ben.evidence(true), now), "kept", "")
	if n := len(returned(t, h, topic, listings, now)); n != 2 {
		t.Errorf("%d listings", n)
	}

	// A second signature is joined. One that is spoiled or foreign is not.
	both := signWith(t, plainListing(anna.id, "pumps", "/ops/cryo", holdNode, testStart), ben.work, anna.keys[0], anna.work)
	both["signatures"].([]any)[2].(obj)["value"] = both["signatures"].([]any)[1].(obj)["value"]
	wantResult(t, "a copy with one more signature", putOne(h, both, newEvidence(), now), "known", "")
	if keys := h.items[digestOf(t, pumps)].Sigs; !slices.Equal(keys, []string{anna.work.id, anna.keys[0].id}) {
		t.Errorf("signatures by %v", keys)
	}

	// Everything is there after a new start.
	h.Close()
	h = open()
	if n := len(returned(t, h, topic, listings, now)); n != 2 {
		t.Errorf("%d listings after a new start", n)
	}
	wantResult(t, "the same again", putOne(h, pumps, newEvidence(), now), "known", "")

	// A revocation ends the right of the working key of ben at its time.
	later := now.Add(48 * time.Hour)
	wantResult(t, "revocation", putOne(h, ben.revoke(t, wwap.FormatInstant(later)), newEvidence(), now), "kept", "")
	if n := len(returned(t, h, topic, listings, now)); n != 2 {
		t.Errorf("%d listings before the revocation takes effect", n)
	}
	if n := len(returned(t, h, topic, listings, later)); n != 1 {
		t.Errorf("%d listings after the revocation took effect", n)
	}
	if _, ok := h.Get(digestOf(t, valves)); ok {
		t.Error("the revoked listing is still returned by name")
	}

	// A newer identity record of anna ends her delegation. Her identity key signed too,
	// and it is not in the new record.
	wantResult(t, "newer identity record", putOne(h, anna.rotate(t), newEvidence(), later), "kept", "")
	if n := len(returned(t, h, topic, listings, later)); n != 0 {
		t.Errorf("%d listings after the change of keys", n)
	}
	h.Close()
	h = open()
	defer h.Close()
	if n := len(returned(t, h, topic, listings, later)); n != 0 {
		t.Errorf("%d listings after the change of keys and a new start", n)
	}
	fresh := signWith(t, plainListing(anna.id, "pumps", "/ops/cryo", holdNode, testStart.Add(time.Hour)), anna.keys[1])
	wantResult(t, "signed with the new key", putOne(h, fresh, newEvidence(), later), "kept", "")

	// After a long silence everything of ben goes, and the keys can not go back.
	h.Expire(later.Add(500 * day))
	if len(h.items) != 0 {
		t.Errorf("%d items after 500 days", len(h.items))
	}
	old := signWith(t, plainListing(anna.id, "old", "/ops/cryo", holdNode, later.Add(500*day)), anna.keys[0])
	wantResult(t, "with the first identity record alone", putOne(h, old, anna.evidence(false), later.Add(500*day)), "refused", wwap.EvidenceMissing)
}

// A signature on the answer and one on the listing can share an identity.
func TestHoldAnswerSharesItsOwnEvidence(t *testing.T) {
	p := newPerson(t, "seller")
	a, b := openTest(t, wwap.Policy{}), openTest(t, wwap.Policy{})
	a.self = p.id
	a.SetRegion(&Region{})
	now := testStart.Add(time.Hour)
	listing := signWith(t, plainListing(p.id, "x", "/ops/cryo", p.id, testStart), p.keys[0])
	wantResult(t, "listing", putOne(a, listing, p.evidence(false), now), "kept", "")
	raw, err := wwap.Canonical(listing)
	if err != nil {
		t.Fatal(err)
	}
	for _, sign := range []bool{false, true} {
		ask := searchFor(t, OfKey(KeyOf("topic", "/ops/cryo")).String(), []any{"wwap.listing"}, 1, now).Obj
		ask["bytes"], ask["sign"] = int64(len(raw)), sign
		q := member(t, ask)
		found, with, evidence, err := a.Find(q, "", nil, true, now)
		if err != nil || len(found["items"].([]any)) != 1 {
			t.Fatal(found, err)
		}
		if !sign {
			if len(with) != 0 {
				t.Fatal("the listing and its identity do not fit")
			}
			continue
		}
		if len(with) != 1 || len(evidence["identity_records"].([]any)) != 1 {
			t.Fatal("the signed answer can enclose the listing and must supply the shared identity")
		}
		body := obj{"record": signWith(t, found, p.keys[0]), "with": []any{with[0]}, "evidence": evidence}
		answer, err := CheckAnswer(q, p.id, body, b, now)
		if err != nil || len(answer.Records) != 1 || answer.Records[0].Digest() != digestOf(t, listing) {
			t.Fatal(answer, err)
		}
	}
}

// MSH-040 and MSH-041. A reader must recognise the same listing-only
// questions as a directory, including an empty answer outside its region.
func TestFilteredDirectoryAnswer(t *testing.T) {
	desk, reader := openTest(t, wwap.Policy{}), openTest(t, wwap.Policy{})
	desk.Directory = true
	now := testStart.Add(time.Hour)
	for _, types := range [][]any{{}, {"wwap.listing"}, {"wwap.listing", "wwap.node"}} {
		for _, filtered := range []bool{false, true} {
			ask := searchFor(t, "/0", types, 8, now).Obj
			if filtered {
				ask["extensions"] = obj{"filter/1": obj{"kinds": []any{"answer"}}}
				ask["critical_extensions"] = []any{"filter/1"}
			}
			q := member(t, ask)
			found, with, evidence, err := desk.Find(q, "", nil, false, now)
			if err != nil || len(with) != 0 {
				t.Fatal(with, err)
			}
			body := obj{"record": found, "with": []any{}, "evidence": evidence}
			answer, err := CheckAnswer(q, holdNode, body, reader, now)
			if err != nil || answer.Covers != (filtered || len(types) == 1) {
				t.Errorf("types %v, filtered %v: %+v %v", types, filtered, answer, err)
			}
		}
	}
}

// TestHoldAnswer sends records from one holder to another as a question and its answer
// do, with real signatures, and spoils one of them on the way.
func TestHoldAnswer(t *testing.T) {
	a, b := openTest(t, wwap.Policy{}), openTest(t, wwap.Policy{})
	a.SetRegion(&Region{}) // covers is true, so the answer's region has to contain the question (MSH-019)
	now := testStart.Add(time.Hour)
	var given []string
	for _, name := range []string{"anna", "ben", "cleo"} {
		p := newPerson(t, name)
		r := putOne(a, signWith(t, plainListing(p.id, "x", "/ops/cryo", holdNode, testStart), p.work), p.evidence(true), now)
		wantResult(t, name, r, "kept", "")
		given = append(given, r.Name)
	}
	q := searchFor(t, OfKey(KeyOf("topic", "/ops/cryo")).String(), []any{"wwap.listing"}, 64, now)
	reply := func() obj {
		found, with, evidence, err := a.Find(q, "", []Peer{{ID: given[0], At: []Address{{"https", "https://192.0.2.1"}}}}, true, now)
		if err != nil {
			t.Fatal(err)
		}
		list := []any{}
		for _, m := range with {
			list = append(list, m)
		}
		return obj{"record": found, "with": list, "evidence": evidence}
	}
	whole, err := CheckAnswer(q, holdNode, reply(), b, now)
	if err != nil || len(whole.Records) != 3 || len(whole.Missing) != 0 || !whole.Covers || len(whole.Near) != 1 {
		t.Fatalf("%+v %v", whole, err)
	}
	spoiled := reply()
	spoiled["with"].([]any)[1].(obj)["signatures"].([]any)[0].(obj)["value"] = "AAAA"
	part, err := CheckAnswer(q, holdNode, resized(t, spoiled), b, now)
	if err != nil || len(part.Records) != 2 || !slices.Equal(part.Missing, given[1:2]) {
		t.Fatalf("%+v %v", part, err)
	}
	if b.records != 0 {
		t.Error("a check keeps nothing")
	}
	p := Put{Evidence: whole.Evidence}
	for _, r := range whole.Records {
		p.Records = append(p.Records, r.Obj)
	}
	for i, r := range b.Offer(p, "", now) {
		wantResult(t, "record "+strconv.Itoa(i), r, "kept", "")
	}
	if n := len(returned(t, b, ListKey{"topic", "/ops/cryo"}, []any{}, now)); n != 3 {
		t.Errorf("%d listings", n)
	}
}

// resized gives the items the sizes that the records have now.
func resized(t *testing.T, body obj) obj {
	for i, m := range body["with"].([]any) {
		raw, err := wwap.Canonical(m)
		if err != nil {
			t.Fatal(err)
		}
		body["record"].(obj)["items"].([]any)[i].(obj)["size"] = strconv.Itoa(len(raw))
	}
	return body
}

// --- load ---

// setting reads a number from the environment, for a run that takes longer.
func setting(name string, standard int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return standard
}

// TestHoldLoad fills a store with listings, 100,000 with HOLD_RECORDS=100000, and
// measures one question and one new record. The signatures count as checked, because
// their time says nothing about the store.
func TestHoldLoad(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	n := setting("HOLD_RECORDS", 30000)
	h := openTest(t, countAsChecked)
	h.SyncEvery = 0
	h.Limits.Records, h.Limits.Checks, h.Limits.AllChecks = 5*n, 1<<30, 1<<30
	all := Region{}
	h.SetRegion(&all)
	const issuers = 500
	for i := range issuers {
		know(t, h, wwap.RawDigest([]byte(strconv.Itoa(i))), 0)
	}
	ids := make([]string, issuers)
	for i := range ids {
		ids[i] = wwap.RawDigest([]byte(strconv.Itoa(i)))
	}
	value := base64.RawURLEncoding.EncodeToString(make([]byte, 300))
	now := testStart
	listing := func(i int) obj {
		m := plainListing(ids[i%issuers], "l"+strconv.Itoa(i), "/load/t"+strconv.Itoa(i%5000), ids[i%7], testStart)
		m["signatures"] = []any{obj{"suite": formOnly, "key_id": placeholderKey, "value": value}}
		return m
	}
	offer := func(from, count int) time.Duration {
		p := Put{Evidence: newEvidence()}
		for i := range count {
			p.Records = append(p.Records, listing(from+i))
		}
		now = now.Add(time.Millisecond)
		start := time.Now()
		results := h.Offer(p, "192.0.0.0/16", now)
		took := time.Since(start)
		for i, r := range results {
			if r.Status != "kept" {
				t.Fatalf("listing %d: %v", from+i, r.JSON())
			}
		}
		return took
	}
	start := time.Now()
	for i := range n { // filled without the checks and with invented names, which are not measured here
		it, raw := filler(t, h, listing(0), ids[0], ids[i%issuers], i, now)
		if err := h.commit(&change{Add: it, Marks: map[string]*Mark{it.Slot: {Revision: it.Revision, Names: []string{it.Name}, Until: it.Expires}}}, raw, false); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d records in %v", n, time.Since(start))
	var sixteen []time.Duration
	for i := range 40 {
		sixteen = append(sixteen, offer(n+500+16*i, 16))
	}
	report(t, "16 new records", sixteen)
	var add, one, wide, page []time.Duration
	var cpuAdd, cpuOne time.Duration
	for i := range 500 {
		used := cpuTime()
		add = append(add, offer(n+i, 1))
		cpuAdd += cpuTime() - used
		k := OfKey(KeyOf("topic", "/load/t"+strconv.Itoa(i*7%5000)))
		used = cpuTime()
		one = append(one, timeFind(t, h, searchFor(t, k.String(), []any{"wwap.listing"}, 64, now), now, n/5000))
		cpuOne += cpuTime() - used
		if i < 50 {
			wide = append(wide, timeFind(t, h, searchFor(t, k.First(4).String(), []any{"wwap.listing"}, 64, now), now, 64))
			page = append(page, timeFind(t, h, searchFor(t, "/0", []any{}, 64, now), now, 64))
		}
	}
	report(t, "new record", add)
	report(t, "question for one key", one)
	report(t, "question for a region of 4 bits", wide)
	report(t, "question for everything", page)
	start = time.Now()
	h.Expire(now.Add(time.Second))
	t.Logf("a look at everything that can end: %v", time.Since(start))
	// The machine of the tests can be busy with other work, so the time of the
	// processor counts. The other times are what a clock on the wall showed.
	cpuAdd, cpuOne = cpuAdd/time.Duration(len(add)), cpuOne/time.Duration(len(one))
	t.Logf("processor time of one new record %v, of one question for one key %v", cpuAdd, cpuOne)
	if cpuAdd > 5*time.Millisecond || cpuOne > 5*time.Millisecond {
		t.Error("too slow")
	}
	dir := filepath.Dir(h.log.path)
	h.Close()
	start = time.Now()
	again, err := OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("opened %d records in %v, file of %d MB", again.records, time.Since(start), again.log.cur.size>>20)
	again.Close()
}

var fillerRaw []byte
var fillerItem *item

// filler makes listing i from listing 0 without reading or signing it.
func filler(t testing.TB, h *Holder, first obj, firstID, id string, i int, now time.Time) (*item, []byte) {
	if fillerRaw == nil {
		r := member(t, first)
		fillerRaw, _ = wwap.Canonical(r.Obj)
		fillerItem = h.newItem(r, fillerRaw, "", now)
	}
	topic, name := "/load/t"+strconv.Itoa(i%5000), "l"+strconv.Itoa(i)
	raw := bytes.Replace(fillerRaw, []byte(`"issuer":"`+firstID), []byte(`"issuer":"`+id), 1)
	raw = bytes.Replace(raw, []byte(`"l0"`), []byte(`"`+name+`"`), 1)
	raw = bytes.Replace(raw, []byte(`"/load/t0"`), []byte(`"`+topic+`"`), 1)
	it := *fillerItem
	it.Name, it.Issuer, it.Slot, it.Size, it.Pos = wwap.RawDigest(raw), id, "wwap.listing "+id+" "+name, int64(len(raw)), h.start.Next
	it.Keys, it.Right, it.SignedBy = []ListKey{{"id", id}, {"topic", topic}}, wwap.Forever, []string{placeholderKey}
	return &it, raw
}

func timeFind(t testing.TB, h *Holder, q *wwap.Record, now time.Time, least int) time.Duration {
	start := time.Now()
	found, with, _, err := h.Find(q, "", nil, true, now)
	took := time.Since(start)
	if err != nil || len(with) < least || len(with) != len(found["items"].([]any)) {
		t.Fatalf("%d records, %v", len(with), err)
	}
	return took
}

func median(d []time.Duration) time.Duration {
	d = slices.Clone(d)
	slices.Sort(d)
	return d[len(d)/2]
}

// cpuTime is what this process has used of the processors so far.
func cpuTime() time.Duration {
	var u syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func report(t testing.TB, what string, d []time.Duration) {
	d = slices.Clone(d)
	slices.Sort(d)
	t.Logf("%s: %d times, median %v, 99 of 100 below %v, longest %v", what, len(d), median(d), d[len(d)*99/100], d[len(d)-1])
}

// --- a process that is killed ---

const childDir, childPart = "HOLD_CHILD_DIR", "HOLD_CHILD_PART"

const childSlots = 200

// TestHoldChild is the process that TestHoldKill kills. It writes new revisions as
// fast as it can and says after each one that it was kept. By its clock 200 of them
// go into a second, so it seldom waits for the disk.
func TestHoldChild(t *testing.T) {
	dir := os.Getenv(childDir)
	if dir == "" {
		t.Skip("only as a child of TestHoldKill")
	}
	part, _ := strconv.Atoi(os.Getenv(childPart))
	h, err := OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, uint64(part))))
	if err != nil {
		t.Fatal(err)
	}
	h.Limits.Checks, h.Limits.AllChecks, h.copyFrom, h.copyStep = 1<<30, 1<<30, 1<<16, 1<<12
	id := wwap.RawDigest([]byte("child"))
	if !h.knows(id) {
		know(t, h, id, 0)
	}
	first := testStart.Add(time.Duration(part) * time.Hour)
	for i := 0; ; i++ {
		slot := i % childSlots
		issued := first.Add(time.Duration(i/childSlots) * time.Second)
		m := plainListing(id, "l"+strconv.Itoa(slot), "/ops/t"+strconv.Itoa(slot%50), id, issued)
		m["signatures"] = []any{obj{"suite": formOnly, "key_id": placeholderKey, "value": "AAAA"}}
		if r := putOne(h, m, newEvidence(), first.Add(time.Duration(i)*time.Second/childSlots)); r.Status != "kept" {
			t.Fatal(r.JSON())
		}
		fmt.Printf("\nkept %d %d\n", slot, issued.Unix())
	}
}

// killedChild runs TestHoldChild and kills it some time after its first report. It
// adds what the child reported to highest and gives the number of reports.
func killedChild(t *testing.T, dir string, part int, after time.Duration, highest map[string]int64) (reports int) {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run=^TestHoldChild$")
	c.Env = append(os.Environ(), childDir+"="+dir, childPart+"="+strconv.Itoa(part))
	pipe, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	for read := bufio.NewScanner(pipe); read.Scan(); {
		if f := strings.Fields(read.Text()); len(f) == 3 && f[0] == "kept" {
			highest[f[1]], _ = strconv.ParseInt(f[2], 10, 64)
			if reports++; reports == 1 {
				time.AfterFunc(after, func() { c.Process.Kill() })
			}
		}
	}
	if err := c.Wait(); err == nil || reports == 0 {
		t.Fatalf("the child ended by itself after %d records, %v", reports, err)
	}
	return reports
}

// TestHoldKill kills a process at a random moment while it writes, 50 times with
// HOLD_KILLS=50. What it had reported is there each time, because the system still
// has what the process wrote. A loss of power is the matter of TestHoldPowerCut.
func TestHoldKill(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	dir := t.TempDir()
	rnd := rand.New(rand.NewPCG(5, 6))
	highest := map[string]int64{}
	id := wwap.RawDigest([]byte("child"))
	kills, reports, silent, copying := setting("HOLD_KILLS", 20), 0, 0, 0
	for part := range kills {
		reports += killedChild(t, dir, part, time.Duration(rnd.IntN(300))*time.Millisecond, highest)
		if _, err := os.Stat(filepath.Join(dir, "records.jsonl"+nextSuffix)); err == nil {
			copying++
		}
		h, err := OpenHolder(dir, holdNode, "public", countAsChecked, rnd)
		if err != nil {
			t.Fatalf("after kill %d: %v", part, err)
		}
		if h.Damaged != 0 {
			t.Errorf("kill %d: %d damaged lines", part, h.Damaged)
		}
		more := false
		for l, revision := range highest {
			m := h.marks["wwap.listing "+id+" l"+l]
			if m == nil || m.Revision < revision || h.items[m.Names[0]] == nil {
				t.Errorf("kill %d: listing %s lost revision %d", part, l, revision)
			} else if m.Revision > revision {
				more = true
			}
		}
		if more {
			silent++
		}
		h.Close()
	}
	t.Logf("%d kills, %d of them while a new file was being written and %d between writing a record and saying so. %d records reported as kept, none lost", kills, copying, silent, reports)
}

// TestHoldPowerCut cuts the file at every kind of place after the last sync, as a
// loss of power can, and spoils the bytes behind the cut.
func TestHoldPowerCut(t *testing.T) {
	dir := t.TempDir()
	h, err := OpenHolder(dir, holdNode, "public", countAsChecked, rand.New(rand.NewPCG(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	h.Limits.Checks = 1 << 30
	id := wwap.RawDigest([]byte("cut"))
	know(t, h, id, 0)
	names := map[string]int64{} // records by the size of the file at the sync that covered them
	pending := []string{}
	synced := int64(0)
	for i := range 300 {
		now := testStart.Add(time.Duration(i) * 100 * time.Millisecond)
		m := plainListing(id, "l"+strconv.Itoa(i), "/ops/t"+strconv.Itoa(i), id, testStart)
		m["signatures"] = []any{obj{"suite": formOnly, "key_id": placeholderKey, "value": "AAAA"}}
		before := h.log.cur.size
		wasDirty := h.log.dirty
		r := putOne(h, m, newEvidence(), now)
		if r.Status != "kept" {
			t.Fatal(r.JSON())
		}
		if wasDirty && h.log.synced.Equal(now) { // this call brought all before it to the disk
			for _, n := range pending {
				names[n] = before
			}
			pending, synced = nil, before
		}
		pending = append(pending, r.Name)
	}
	if len(pending) > 11 {
		t.Errorf("%d records were not on the disk for more than a second", len(pending))
	}
	whole, err := os.ReadFile(filepath.Join(dir, "records.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	h.Close()
	rnd := rand.New(rand.NewPCG(9, 9))
	for i := range 60 {
		cut := synced + rnd.Int64N(int64(len(whole))-synced+1)
		torn := slices.Clone(whole[:cut])
		if i%2 == 0 {
			torn = append(torn, make([]byte, rnd.IntN(3000))...) // blocks that were never written
		}
		other := t.TempDir()
		if err := os.WriteFile(filepath.Join(other, "records.jsonl"), torn, 0o600); err != nil {
			t.Fatal(err)
		}
		h, err := OpenHolder(other, holdNode, "public", countAsChecked, rnd)
		if err != nil {
			t.Fatalf("cut at %d of %d: %v", cut, len(whole), err)
		}
		for n := range names {
			if h.items[n] == nil {
				t.Errorf("cut at %d: a record is lost that was older than a second", cut)
			}
		}
		h.Close()
	}
}

// --- a flood ---

// TestHoldFlood: 1,200 honest listings are held under one topic. Then one address
// group offers 3,000 others with new issuers, new slots and all kinds of nodes.
func TestHoldFlood(t *testing.T) {
	h := openTest(t, countAsChecked)
	h.Limits.Checks, h.Limits.AllChecks = 1<<30, 1<<30
	all := Region{}
	h.SetRegion(&all)
	placeholder := []any{obj{"suite": formOnly, "key_id": placeholderKey, "value": "AAAA"}}
	give := func(m obj, group string, now time.Time) Result {
		m["signatures"] = placeholder
		if id := signerIn(m); !h.knows(id) {
			know(t, h, id, 0)
		}
		return h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{m}}, group, now)[0]
	}
	now := testStart
	node := func(i int, network string) string {
		id := wwap.RawDigest([]byte("node " + network + strconv.Itoa(i)))
		if !h.knows(id) {
			give(plainNode(id, fmt.Sprintf("https://%s.%d.%d:8443", network, i/250, i%250+1), testStart), "", now)
		}
		return id
	}
	var first []string
	for i := range 1200 { // 80 networks with 15 listings each
		now = now.Add(time.Second)
		issuer := wwap.RawDigest([]byte("honest " + strconv.Itoa(i/15)))
		r := give(plainListing(issuer, "x"+strconv.Itoa(i), "/ops/cryo", node(i, fmt.Sprintf("10.%d", i%80)), testStart), fmt.Sprintf("10.%d.0.0/16", i%80), now)
		if i < keyPlaces/2 {
			first = append(first, r.Name)
		}
		if i < keyPlaces && r.Status != "kept" {
			t.Fatalf("honest listing %d: %v", i, r.JSON())
		}
	}
	key := KeyOf("topic", "/ops/cryo")
	flood := map[string]bool{}
	for i := range 3000 {
		now = now.Add(time.Second)
		issuer := wwap.RawDigest([]byte("flood " + strconv.Itoa(i/15)))
		at := "unknown node"
		switch i % 3 {
		case 0:
			at = wwap.RawDigest([]byte("nobody " + strconv.Itoa(i)))
		case 1:
			at = node(i%200, "172.16")
		default:
			at = node(i%1200, fmt.Sprintf("10.%d", i%80)) // it names the nodes of others
		}
		r := give(plainListing(issuer, "x"+strconv.Itoa(i), "/ops/cryo", at, testStart), "172.16.0.0/16", now)
		flood[r.Name] = true
	}
	list := h.index.get(key).of("wwap.listing")
	if len(list) != keyPlaces {
		t.Errorf("%d records under the key", len(list))
	}
	bad, own := 0, 0
	for _, it := range list {
		if flood[it.Name] {
			bad++
			if it.Group == "" && slices.Contains(h.networks(it, now), "172.16.0.0/16") {
				own++
			}
		}
	}
	for i, n := range first {
		if !slices.ContainsFunc(list, func(it *item) bool { return it.Name == n }) {
			t.Errorf("honest listing %d of the longest held was pushed out", i)
		}
	}
	if bad > keyPlaces/senderPlaces {
		t.Errorf("the flood has %d places", bad)
	}
	if own > networkPlaces {
		t.Errorf("%d listings of one address group", own)
	}
	t.Logf("of %d places the flood has %d, of these %d on its own nodes", len(list), bad, own)
}

// --- the state after a new start ---

// stateOf writes down everything that has to survive a new start.
func stateOf(t *testing.T, h *Holder) map[string]string {
	t.Helper()
	out := map[string]string{}
	records, objects, outside, keys, size := 0, 0, 0, 0, int64(0)
	for name, it := range h.items {
		b, err := h.raw(it)
		if err != nil || it.Type != "" && !bytes.Contains(b, []byte(it.Type)) || int64(len(b)) != it.Size {
			t.Fatalf("%s %s: %d bytes for %d, %v", it.Type, name, len(b), it.Size, err)
		}
		c := *it
		c.at, c.next, c.lists, c.nets, c.netsAt, c.netsOf, c.dropped = span{}, span{}, nil, nil, time.Time{}, 0, false
		out[name], _ = marshal(c)
		if it.Type == "" {
			objects++
			continue
		}
		records, size, keys = records+1, size+it.Size, keys+len(it.Keys)
		if !h.duty(it) {
			outside++
		}
		for _, k := range it.Keys {
			if l := h.index.get(k.Key()); l == nil || count(l.of(it.Type), func(x *item) bool { return x == it }) != 1 {
				t.Fatalf("%s is not under its key %v", name, k)
			}
		}
	}
	if records != h.records || objects != h.objects || size != h.bytes || outside != h.outside || keys != h.keys {
		t.Fatalf("counted %d %d %d %d %d, have %d %d %d %d %d", records, objects, size, outside, keys, h.records, h.objects, h.bytes, h.outside, h.keys)
	}
	listed := 0
	h.index.within(Region{}, func(l *listing) bool {
		for _, x := range l.types {
			listed += len(x.items)
			if !slices.IsSortedFunc(x.items, func(a, b *item) int { return int(a.Pos) - int(b.Pos) }) || slices.ContainsFunc(x.items, func(it *item) bool { return it.dropped }) {
				t.Fatalf("a wrong list under %v", l.at)
			}
		}
		return true
	})
	out["listed"] = strconv.Itoa(listed)
	for slot, m := range h.marks {
		out["mark "+slot], _ = marshal(m)
	}
	for id, p := range h.parties {
		out["party "+id] = fmt.Sprint(len(p.identities), len(p.delegations), len(p.revocations), statements(p), p.floor, p.ended)
	}
	for g, s := range h.senders {
		out["sender "+g] = fmt.Sprint(s.records, s.objects, s.marks)
	}
	return out
}

func marshal(v any) (string, error) { b, err := json.Marshal(v); return string(b), err }

// TestHoldRestart changes a store at random, with new files being written all the
// time, and compares it with what a new start reads.
func TestHoldRestart(t *testing.T) {
	dir := t.TempDir()
	rnd := rand.New(rand.NewPCG(11, 12))
	now := testStart
	region, _ := ParseRegion("8/1")
	open := func() *Holder {
		h, err := OpenHolder(dir, holdNode, "public", countAsChecked, rnd)
		if err != nil {
			t.Fatal(err)
		}
		h.SyncEvery, h.copyFrom, h.copyStep, h.keyPlaces = -1, 1<<14, 1<<13, 24
		h.Limits.Checks, h.Limits.AllChecks = 1<<30, 1<<30
		h.SetRegion(&region)
		return h
	}
	h := open()
	placeholder := []any{obj{"suite": formOnly, "key_id": placeholderKey, "value": "AAAA"}}
	starts, files, between := 0, 0, 0
	status := map[string]int{}
	for i := range 5000 {
		now = now.Add(time.Duration(rnd.IntN(4000)) * time.Second)
		id := wwap.RawDigest([]byte("random " + strconv.Itoa(rnd.IntN(15))))
		if !h.knows(id) {
			know(t, h, id, -1)
		}
		issued := now.Add(-time.Duration(rnd.IntN(40)) * time.Hour)
		var p Put
		switch rnd.IntN(10) {
		case 0:
			p.Objects = [][]byte{bytes.Repeat([]byte{byte(rnd.IntN(256))}, 1+rnd.IntN(2000))}
		case 1:
			m := plainNode(id, fmt.Sprintf("https://10.%d.0.1:8443", rnd.IntN(30)), issued)
			m["signatures"] = placeholder
			p.Records = []map[string]any{m}
		case 2:
			p.Records = []map[string]any{{"type": "wwap.revocation", "version": int64(1), "identity": id, "identity_sequence": "0", "delegation_ids": []any{"d1"},
				"effective_at": wwap.FormatInstant(now.Add(time.Duration(rnd.IntN(90)-20) * day)), "reason": "stolen", "signatures": placeholder}}
		default:
			m := plainListing(id, "l"+strconv.Itoa(rnd.IntN(10)), "/random/t"+strconv.Itoa(rnd.IntN(4)), id, issued)
			m["signatures"] = placeholder
			if rnd.IntN(3) == 0 {
				m["signatures"] = []any{obj{"suite": formOnly, "key_id": workingKey, "value": "AAAA"}}
			}
			if rnd.IntN(8) == 0 {
				m["withdrawn"] = true
			}
			p.Records = []map[string]any{m}
		}
		p.Evidence = newEvidence()
		status[h.Offer(p, fmt.Sprintf("10.%d.0.0/16", rnd.IntN(4)), now)[0].Status]++
		if rnd.IntN(200) == 0 {
			h.Expire(now)
		}
		if rnd.IntN(400) > 0 && (h.log.next == nil || rnd.IntN(60) > 0) {
			continue
		}
		before := stateOf(t, h)
		files += h.log.cur.no - 1
		if h.log.next != nil {
			between++
		}
		h.log.flush()
		h.log.abandon()
		h.log.cur.f.Close() // as when the process ends without a word
		h = open()
		starts++
		if after := stateOf(t, h); !maps.Equal(before, after) {
			for k := range before {
				if before[k] != after[k] {
					t.Errorf("step %d: %s\nbefore %s\nafter  %s", i, k, before[k], after[k])
				}
			}
			for k := range after {
				if _, ok := before[k]; !ok {
					t.Errorf("step %d: %s appeared: %s", i, k, after[k])
				}
			}
			t.FailNow()
		}
	}
	t.Logf("%d starts, %d of them while a new file was half written, %d new files, %v, %d records at the end", starts, between, files, status, h.records)
	if starts < 10 || files < 2 || between < 1 {
		t.Error("the test did too little")
	}
	h.Close()
}

func statements(p *party) (n int) {
	for _, t := range p.rest {
		n += len(t.items)
	}
	return n
}
