package mesh

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// holdGroups are the vector groups of the row HOLD. Each function runs one case and
// gives its result in the form of `expect`.
var holdGroups = map[string]func(t *testing.T, f *holdFile, c obj) any{
	"names": holdName, "keys": holdKeys, "copies": holdCopies, "places": holdPlaces, "files": holdFileCase,
	"filters": holdFilter, "forms": holdForm, "slots": holdSlots, "finds": holdFind, "founds": holdFound, "bodies": holdBody,
}

type obj = map[string]any

type holdFile struct {
	Cases   []obj
	Records map[string]obj
}

func readVectors(t *testing.T, name string) *holdFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "spec", "vectors", "mesh", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	f := &holdFile{}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if err := d.Decode(f); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Cases {
		wholeNumbers(c)
	}
	for _, r := range f.Records {
		wholeNumbers(r)
	}
	return f
}

// wholeNumbers turns the numbers of a case into int64, as the strict parser gives
// them. Another number stays as it is and is refused later.
func wholeNumbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		if n, err := x.Int64(); err == nil {
			return n
		}
	case []any:
		for i := range x {
			x[i] = wholeNumbers(x[i])
		}
	case map[string]any:
		for k := range x {
			x[k] = wholeNumbers(x[k])
		}
	}
	return v
}

func TestVectors(t *testing.T) {
	names := make([]string, 0, len(holdGroups))
	for name := range holdGroups {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			f, passed := readVectors(t, name), 0
			for _, c := range f.Cases {
				if t.Run(c["id"].(string), func(t *testing.T) { holdCompare(t, c["expect"], holdGroups[name](t, f, c)) }) {
					passed++
				}
			}
			t.Logf("GROUP %s: %d of %d", name, passed, len(f.Cases))
		})
	}
}

func holdCompare(t *testing.T, want, have any) {
	t.Helper()
	if want == nil {
		return // a story has its expectations in the steps
	}
	plainText := func(v any) any {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		var out any
		json.Unmarshal(b, &out)
		return out
	}
	if w, h := plainText(want), plainText(have); !reflect.DeepEqual(w, h) {
		t.Errorf("want %.900v\nhave %.900v", w, h)
	}
}

func accepted(err error) any {
	if err != nil {
		return obj{"error": wwap.CodeOf(err)}
	}
	return obj{"accepted": true}
}

func instantOf(t *testing.T, v any) time.Time {
	s, _ := v.(string)
	at, err := wwap.ParseInstant(s)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// patternOf gives bytes in hexadecimal, or a pattern that is repeated.
func patternOf(t *testing.T, v any) []byte {
	times := int64(1)
	if m, ok := v.(obj); ok {
		v, times = m["repeat"], m["times"].(int64)
	}
	b, err := hex.DecodeString(v.(string))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Repeat(b, int(times))
}

// member reads a record that has not all of its members.
func member(t testing.TB, m obj) *wwap.Record {
	name, err := wwap.RecordDigest(m)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := wwap.Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	r, err := wwap.Trusted(raw, m["type"].(string), name)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// --- names, keys, files, filters, forms ---

func holdName(t *testing.T, _ *holdFile, c obj) any {
	b, name := patternOf(t, c["bytes"]), c["name"].(string)
	if err := CheckName(name, b); err != nil {
		return obj{"error": wwap.CodeOf(err)}
	}
	return obj{"object": kindOf(name, b)}
}

func kindOf(name string, b []byte) string {
	if name == wwap.RawDigest(b) {
		return "bytes"
	}
	return "record"
}

func holdKeys(t *testing.T, _ *holdFile, c obj) any {
	if v, ok := c["value"].(string); ok {
		k := KeyOf(c["kind"].(string), v)
		return obj{"key": hex.EncodeToString(k[:])}
	}
	if topic, ok := c["topic"].(string); ok {
		if err := CheckTopic(topic); err != nil {
			return obj{"error": wwap.CodeOf(err)}
		}
		return obj{"listed_under": prefixes(topic)}
	}
	if earlier, ok := c["earlier"].(obj); ok {
		out := []any{}
		for _, k := range KeysDropped(member(t, earlier), member(t, c["record"].(obj))) {
			out = append(out, []any{k.Kind, k.Value})
		}
		return obj{"old_keys": out}
	}
	out := []any{}
	r := member(t, c["record"].(obj))
	keys := KeysOf(r)
	if r.Type == "wwap.book-consent" {
		keys = KeysOfConsent(c["book"].(string))
	}
	for _, k := range keys {
		out = append(out, []any{k.Kind, k.Value})
	}
	return obj{"keys": out}
}

func holdFileCase(t *testing.T, _ *holdFile, c obj) any {
	f, _ := FileOf(patternOf(t, c["bytes"]))
	return obj{"name": f.Name, "root": f.Root, "count": decimalText(f.Count), "size": decimalText(f.Size)}
}

func decimalText(n uint64) string { b, _ := json.Marshal(n); return string(b) }

func holdFilter(t *testing.T, f *holdFile, c obj) any {
	filter, err := NewFilter(c["filter"])
	if err != nil {
		return obj{"error": wwap.CodeOf(err)}
	}
	return obj{"matches": filter.Matches(member(t, f.Records[c["listing"].(string)]))}
}

func holdForm(_ *testing.T, _ *holdFile, c obj) any {
	_, err := wwap.CheckRecord(c["record"], c["expected_type"].(string))
	return accepted(err)
}

// --- a holder for the vectors ---

// formOnly is the suite of the placeholder signatures. In most groups these count as
// checked, so the policy of these tests accepts every one of them.
const formOnly = "urn:example:form-only/1"

var countAsChecked = wwap.Policy{Other: map[string]wwap.CheckFunc{formOnly: func(_, _, _ []byte) bool { return true }}}

var holdNode = "shake256-512:" + strings.Repeat("ab", 64)

func openTest(t *testing.T, pol wwap.Policy) *Holder {
	t.Helper()
	h, err := OpenHolder(t.TempDir(), holdNode, "public", pol, rand.New(rand.NewPCG(1, 2)))
	if err != nil {
		t.Fatal(err)
	}
	h.SyncEvery = -1
	h.Now = true
	t.Cleanup(func() { h.Close() })
	return h
}

const (
	placeholderKey = "k00000000000000000000000000000000"
	workingKey     = "k11111111111111111111111111111111"
)

// know gives the holder an identity with the key of the placeholder signatures and
// the working key d1. size is the number of bytes that its evidence is to have, or -1
// for the true one.
func know(t *testing.T, h *Holder, id string, size int64) {
	knowExpiring(t, h, id, size, "2027-12-01T00:00:00Z")
}

func knowExpiring(t *testing.T, h *Holder, id string, size int64, expires string) {
	t.Helper()
	key := func(id string) obj { return obj{"key_id": id, "suite": formOnly, "public_key": "AAAA"} }
	first := obj{"type": "wwap.identity", "version": int64(1), "sequence": "0", "identity": nil, "previous": nil, "keys": []any{key(placeholderKey)},
		"threshold": int64(1), "next": nil, "nonce": id, "issued_at": "2026-01-01T00:00:00Z", "signatures": []any{}}
	d1 := obj{"type": "wwap.delegation", "version": int64(1), "delegation_id": "d1", "identity": id, "identity_sequence": "0", "key": key(workingKey),
		"purposes": []any{"mesh", "offer"}, "limits": []any{}, "not_before": "2026-01-01T00:00:00Z", "expires_at": expires, "signatures": []any{}}
	for _, m := range []obj{first, d1} {
		r := member(t, m)
		raw, _ := wwap.Canonical(m)
		it := h.newItem(r, raw, "", time.Time{})
		it.Issuer, it.Keys, it.Right, it.Own = id, nil, wwap.Forever, true
		if r.Type == "wwap.identity" && size >= 0 {
			it.Size = size
		} else if size >= 0 {
			it.Size = 0
		}
		if err := h.commit(&change{Add: it}, raw, false); err != nil {
			t.Fatal(err)
		}
	}
}

// signedBy names the key of the placeholder signature: that of the identity or d1.
func signedBy(r obj, by any) obj {
	if by == "d1" {
		for _, s := range r["signatures"].([]any) {
			s.(obj)["key_id"] = workingKey
		}
	}
	return r
}

// keyring puts the placeholder signatures of a story under the keys that its identity and delegation records name.
// The signatures count as checked, but not who has to sign.
type keyring struct{ identity, working map[string][]any }

func newKeyring(steps []any) *keyring {
	k := &keyring{identity: map[string][]any{}, working: map[string][]any{}}
	for _, x := range steps {
		if r, _ := x.(obj)["record"].(obj); r["type"] == "wwap.identity" && r["identity"] == nil {
			name, _ := wwap.RecordDigest(r)
			k.identity[name] = nil
		}
	}
	return k
}

// sign tells whether the story brings the identity records of this signer, and then signs r with the right keys.
func (k *keyring) sign(r obj, by any) bool {
	id := signerIn(r)
	if r["type"] == "wwap.identity" && id == "" {
		id, _ = wwap.RecordDigest(r)
	}
	if _, told := k.identity[id]; !told {
		return false
	}
	with := k.identity[id]
	switch {
	case r["type"] == "wwap.identity": // the new keys and those before
		with = append(slices.Clone(r["keys"].([]any)), with...)
		k.identity[id] = r["keys"].([]any)
	case r["type"] == "wwap.delegation":
		k.working[id] = []any{r["key"]}
	case by == "d1":
		with = k.working[id]
	}
	list := []any{}
	for _, x := range with {
		list = append(list, obj{"suite": x.(obj)["suite"], "key_id": x.(obj)["key_id"], "value": strings.Repeat("A", 17088*4/3)}) // the length of slh-dsa-shake-128f
	}
	r["signatures"] = list
	return true
}

func signerIn(r obj) string {
	for _, k := range []string{"issuer", "identity"} {
		if s, ok := r[k].(string); ok {
			return s
		}
	}
	return ""
}

func (h *Holder) knows(id string) bool { return h.parties[id] != nil }

// --- slots ---

func holdSlots(t *testing.T, _ *holdFile, c obj) any {
	yes := func(_, _, _ []byte) bool { return true }
	h := openTest(t, wwap.Policy{Other: map[string]wwap.CheckFunc{formOnly: yes, "slh-dsa-shake-128f": yes}})
	ring := newKeyring(c["steps"].([]any))
	all := Region{}
	h.SetRegion(&all)
	expiries := map[string]string{}
	for _, x := range c["steps"].([]any) {
		r, _ := x.(obj)["record"].(obj)
		if r["type"] == "wwap.delegation" {
			expiries[r["identity"].(string)] = r["expires_at"].(string)
		}
	}
	signers, only := c["signers"].([]any)
	for _, id := range signers {
		knowExpiring(t, h, id.(string), 0, cmp.Or(expiries[id.(string)], "2027-12-01T00:00:00Z"))
	}
	for i, x := range c["steps"].([]any) {
		step := x.(obj)
		var have any
		switch step["do"] {
		case "offered":
			r := signedBy(step["record"].(obj), step["by"])
			if id := signerIn(r); !ring.sign(r, step["by"]) && !only && id != "" && !h.knows(id) {
				knowExpiring(t, h, id, 0, cmp.Or(expiries[id], "2027-12-01T00:00:00Z"))
			}
			put := Put{Evidence: newEvidence(), Records: []map[string]any{r}}
			var result Result
			if r["type"] == "wwap.book-consent" {
				book := step["book"].(string)
				issuer := r["issuer"].(string)
				shelf := &Shelf{Book: book, Terms: map[string]*BookPaper{book: {Name: book, Type: "wwap.book", Members: []string{issuer}, Quorum: 1}}}
				result = h.OfferConsent(put, shelf, "192.0.0.0/16", instantOf(t, step["at"]))[0]
			} else {
				result = h.Offer(put, "192.0.0.0/16", instantOf(t, step["at"]))[0]
			}
			got := result.JSON()
			delete(got, "name")
			have = got
		case "asked":
			now := instantOf(t, step["at"])
			h.Expire(now)
			q, err := wwap.CheckRecord(step["question"], "wwap.find")
			if err != nil {
				t.Fatal(err)
			}
			if audience := q.Str("audience"); audience != "" {
				h.self = audience
			}
			found, with, _, err := h.Find(q, q.Str("issuer"), nil, true, now)
			if err != nil {
				have = obj{"error": wwap.CodeOf(err)}
			} else {
				have = obj{"items": namesOf(found), "with": len(with), "more": found["more"], "covers": found["covers"]}
			}
		case "evidence-arrives":
			for _, id := range step["signers"].([]any) {
				know(t, h, id.(string), 0)
			}
			have = obj{"accepted": true}
		case "dropped":
			name, err := wwap.RecordDigest(step["record"].(obj))
			if err != nil {
				t.Fatal(err)
			}
			if err := h.Drop(name); err != nil {
				t.Fatal(err)
			}
			have = obj{"accepted": true}
		default:
			t.Fatalf("step %v", step["do"])
		}
		t.Logf("step %d: %v", i, step["do"])
		holdCompare(t, step["expect"], have)
	}
	return nil
}

func namesOf(found obj) []any {
	out := []any{}
	for _, x := range found["items"].([]any) {
		out = append(out, x.(obj)["name"])
	}
	return out
}

// --- finds ---

func holdFind(t *testing.T, f *holdFile, c obj) any {
	q, err := wwap.CheckRecord(c["question"], "wwap.find")
	if err != nil {
		return obj{"error": wwap.CodeOf(err)}
	}
	mark, err := fingerprint(q)
	if err != nil {
		t.Fatal(err)
	}
	if c["part"] == true {
		return obj{"last_part": mark}
	}
	h := openTest(t, countAsChecked)
	if order, ok := c["order"].(string); ok {
		h.start.Order, h.start.Next = order, 100
		after, _ := c["after"].(string)
		return obj{"from": h.startAt(after, mark)}
	}
	now := instantOf(t, c["at"])
	covers := holdReceive(t, h, f, c, now)
	// Signatures in this group count as checked. The node, independently of
	// the question, supplies the identity against which to check its audience.
	asker := q.Str("issuer")
	if c["pages"] == true {
		pages := []any{}
		for more := true; more; {
			found, _, _, err := h.Find(q, asker, nil, covers(q), now)
			if err != nil {
				t.Fatal(err)
			}
			pages, more = append(pages, namesOf(found)), found["more"] == true
			m := obj{}
			for k, v := range q.Obj {
				m[k] = v
			}
			m["after"] = found["next"]
			if q, err = wwap.CheckRecord(m, "wwap.find"); err != nil {
				t.Fatal(err)
			}
		}
		return obj{"pages": pages}
	}
	found, with, _, err := h.Find(q, asker, nil, covers(q), now)
	if err != nil {
		return obj{"error": wwap.CodeOf(err)}
	}
	if _, err := wwap.CheckRecord(found, "wwap.found"); err != nil {
		t.Errorf("the answer itself: %v", err)
	}
	names := []any{}
	for _, m := range with {
		n, _ := wwap.RecordDigest(m)
		names = append(names, n)
	}
	next := found["next"].(string)
	return obj{"items": found["items"], "with": names, "next": next[strings.LastIndex(next, ".")+1:], "more": found["more"], "covers": found["covers"], "region": found["region"]}
}

// holdReceive makes the node of a case and gives it its records.
func holdReceive(t *testing.T, h *Holder, f *holdFile, c obj, now time.Time) (covers func(*wwap.Record) bool) {
	node := c["node"].(obj)
	if id, ok := node["id"].(string); ok {
		h.self = id
	}
	cov := &Covers{LiveSince: now.Add(-100 * time.Hour), LastLive: now, Now: true}
	if s, ok := node["own"].(string); ok {
		own, err := ParseRegion(s)
		if err != nil {
			t.Fatal(err)
		}
		h.SetRegion(&own)
		cov.Own = &own
	}
	held, _ := node["held_back"].([]any)
	for _, s := range held {
		part, err := ParseRegion(s.(string))
		if err != nil {
			t.Fatal(err)
		}
		cov.Parts = append(cov.Parts, Part{Region: part, Since: now})
	}
	h.Directory = node["directory"] == true
	sizes, _ := node["evidence"].(obj)
	for _, name := range c["received"].([]any) {
		r := f.Records[name.(string)]
		if id := signerIn(r); !h.knows(id) {
			n, _ := sizes[id].(int64)
			know(t, h, id, n)
		}
		if got := h.Offer(Put{Evidence: newEvidence(), Records: []map[string]any{r}}, "", now)[0]; got.Status != "kept" {
			t.Fatalf("%v: %v", name, got.JSON())
		}
	}
	return func(q *wwap.Record) bool {
		if q.Str("region") == "" {
			return false
		}
		r, _ := ParseRegion(q.Str("region"))
		return cov.Covers(&r, now)
	}
}

// --- founds and bodies ---

func holdFound(t *testing.T, _ *holdFile, c obj) any {
	q, err := wwap.CheckRecord(c["question"], "wwap.find")
	if err != nil {
		t.Fatal(err)
	}
	h := openTest(t, countAsChecked)
	body := c["body"].(obj)
	record, _ := body["record"].(obj)
	list, _ := body["with"].([]any)
	// Fill in a test identity only for signers without a first record in the answer.
	evidence, _ := body["evidence"].(obj)
	identities, _ := evidence["identity_records"].([]any)
	given := make(map[string]bool)
	for _, r := range identities {
		if first, ok := r.(obj); ok && first["sequence"] == "0" {
			given[identityIn(first)] = true
		}
	}
	for _, x := range append(slices.Clone(list), any(record)) {
		if id := signerIn(x.(obj)); id != "" && !given[id] && !h.knows(id) {
			know(t, h, id, 0)
		}
	}
	a, err := CheckAnswer(q, c["asked"].(string), body, h, instantOf(t, c["at"]))
	if err != nil {
		return obj{"error": wwap.CodeOf(err)}
	}
	// used is the records the asker keeps (MSH-019, MSH-022). An unverified one is left out.
	used := []any{}
	for _, r := range a.Records {
		used = append(used, r.Digest())
	}
	return obj{"used": used}
}

func holdBody(t *testing.T, _ *holdFile, c obj) any {
	op, body := c["operation"].(string), c["body"].(obj)
	fill, _ := c["fill"].([]any)
	for i, n := range fill {
		b := bytes.Repeat([]byte{byte(i)}, int(n.(int64)))
		body["objects"] = append(body["objects"].([]any), base64.RawURLEncoding.EncodeToString(b))
	}
	if op == "report" {
		err := CheckBody(op, body)
		if reply, ok := c["reply"].(obj); err == nil && ok {
			err = CheckReportReply(body["report_id"].(string), reply)
		}
		return accepted(err)
	}
	if op == "get" {
		return holdGet(t, body, c["reply"].(obj))
	}
	p, err := ParsePut(body)
	if err != nil {
		return obj{"error": wwap.CodeOf(err)}
	}
	if reply, ok := c["reply"].(obj); ok {
		return accepted(CheckResults(p, reply))
	}
	return obj{"names": p.Names()}
}

func holdGet(t *testing.T, body, reply obj) any {
	if err := CheckBody("get", body); err != nil {
		t.Fatal(err)
	}
	b, err := CheckGot(body["name"].(string), reply)
	if err != nil {
		return obj{"error": wwap.CodeOf(err)}
	}
	return obj{"object": kindOf(body["name"].(string), b)}
}

// --- copies ---

func holdCopies(t *testing.T, f *holdFile, c obj) any {
	h := openTest(t, wwap.Policy{})
	now := instantOf(t, c["at"])
	evidence := newEvidence()
	for _, x := range c["evidence"].([]any) {
		r := f.Records[x.(string)]
		list := evidenceList[r["type"].(string)]
		evidence[list] = append(evidence[list].([]any), any(r))
	}
	name, last := "", Result{}
	for _, x := range c["copies"].([]any) {
		r := f.Records[x.(string)]
		n, err := wwap.RecordDigest(r)
		if err != nil {
			t.Fatal(err)
		}
		if name != "" && n != name {
			a, b := member(t, f.Records[c["copies"].([]any)[0].(string)]), member(t, r)
			_, err := JoinCopies(a, b)
			return accepted(err)
		}
		name = n
		last = h.Offer(Put{Evidence: evidence, Records: []map[string]any{r}}, "192.0.0.0/16", now)[0]
	}
	b, ok := h.Get(name)
	if !ok {
		return obj{"error": *last.Code}
	}
	v, _ := wwap.ParseStrict(b)
	keys := []any{}
	for _, s := range v.(obj)["signatures"].([]any) {
		keys = append(keys, s.(obj)["key_id"])
	}
	return obj{"key_ids": keys}
}

// --- places ---

// holdPlaces offers the slots of a case in the order in which they are held, to a
// key with a smaller number of places and a draw that the case gives.
func holdPlaces(t *testing.T, _ *holdFile, c obj) any {
	h := openTest(t, countAsChecked)
	draw := map[string]uint64{}
	h.keyPlaces, h.drawn = int(c["places"].(int64)), func(slot string) uint64 { return draw[slot] }
	start := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	k := ListKey{Kind: "object", Value: "x"}
	if c["topic"] == true {
		k.Kind = "topic"
	}
	if c["own_key"] == true {
		k.Kind = "id"
	}
	kind := "wwap.listing"
	for _, x := range c["offered"].([]any) {
		if o := x.(obj); o["by_the_issuer"] == true {
			kind = "wwap.notice"
			h.insert(&item{Name: k.Value, Type: "wwap.listing", Issuer: o["issuer"].(string), Right: wwap.Forever, Pos: h.start.Next, Offered: start})
			break
		}
	}
	for i, x := range c["offered"].([]any) {
		o := x.(obj)
		slot, group := o["slot"].(string), o["group"].(string)
		n, _ := o["drawn"].(int64)
		draw[slot] = uint64(n)
		node := "node in " + group
		if !h.knows(node) {
			h.insert(&item{Name: node, Type: "wwap.node", Issuer: node, Slot: node, Group: group, Right: wwap.Forever, Pos: h.start.Next, Offered: start})
		}
		if o["known"] == false {
			node = "nobody"
		}
		now := start.Add(time.Duration(i) * time.Second)
		if o["second"] != true && h.items[slot] != nil {
			held := h.items[slot]
			held.Brought = addBringer(held.bringers(), group)
			continue
		}
		name := slot
		if o["second"] == true {
			name += "#second"
		}
		it := &item{Name: name, Type: kind, Issuer: o["issuer"].(string), Slot: slot, Nodes: []string{node}, Keys: []ListKey{k},
			Right: wwap.Forever, Pos: h.start.Next, Since: now, Offered: now, From: group, Brought: groupsFrom(group)}
		out, err := h.places(it, nil, now)
		if err != nil {
			continue
		}
		for _, l := range out {
			h.leave(h.items[l.Name], l.Key)
		}
		h.insert(it)
	}
	kept := []any{}
	seen := map[string]bool{}
	for _, x := range c["offered"].([]any) {
		o := x.(obj)
		if o["second"] == true {
			continue
		}
		if slot := o["slot"].(string); (h.items[slot] != nil || h.items[slot+"#second"] != nil) && !seen[slot] {
			kept, seen[slot] = append(kept, slot), true
		}
	}
	return obj{"kept": kept}
}
