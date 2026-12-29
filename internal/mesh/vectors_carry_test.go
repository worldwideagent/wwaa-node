package mesh

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// The vector files of the CARRY row. Each case is TestVectorsCarry/<group>/<id>.
// The name differs from the other rows because all are in one package, and
// -run 'TestVectors/packs' still finds it.

type carryCase = map[string]any

// carryFile reads one vector file.
func carryFile(t *testing.T, group string) map[string]any {
	t.Helper()
	b, err := os.ReadFile("../../spec/vectors/mesh/" + group + ".json")
	if err != nil {
		t.Fatal(err)
	}
	v, err := wwap.ParseStrict(b)
	if err != nil {
		t.Fatal(err)
	}
	return v.(map[string]any)
}

func TestVectorsCarry(t *testing.T) {
	groups := []struct {
		name string
		run  func(t *testing.T, file, c carryCase)
	}{{"packs", carryPack}, {"bundles", carryBundle}, {"parcels", carryParcel}, {"feeds", carryFeed}, {"heads", carryHeads}, {"books", carryBook}}
	for _, g := range groups {
		t.Run(g.name, func(t *testing.T) {
			file, good := carryFile(t, g.name), 0
			cases := file["cases"].([]any)
			for _, x := range cases {
				c := x.(carryCase)
				if t.Run(c["id"].(string), func(t *testing.T) { g.run(t, file, c) }) {
					good++
				}
			}
			t.Logf("vectors %s: %d of %d", g.name, good, len(cases))
		})
	}
}

// carrySame compares a result with the member expect of a case or a step.
func carrySame(t *testing.T, where string, want, got any) {
	t.Helper()
	if !wwap.Equal(want, got) {
		w, _ := wwap.Canonical(want)
		g, _ := wwap.Canonical(got)
		t.Errorf("%s\n want %.600s\n got  %.600s", where, w, g)
	}
}

func carryErrorOr(err error, ok map[string]any) map[string]any {
	if err != nil {
		return map[string]any{"error": wwap.CodeOf(err)}
	}
	return ok
}

func carryHex(t *testing.T, v any) []byte {
	t.Helper()
	b, err := hex.DecodeString(v.(string))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func carryTime(t *testing.T, v any) time.Time {
	t.Helper()
	at, err := wwap.ParseInstant(v.(string))
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func carryAny(names []string) []any {
	out := []any{}
	for _, n := range names {
		out = append(out, n)
	}
	return out
}

func carryPack(t *testing.T, _, c carryCase) {
	puts, status, names, err := ReadPack(carryHex(t, c["bytes"]))
	got := map[string]any{"frames": len(puts), "names": carryAny(names), "state": status, "code": nil}
	if err != nil {
		got["code"] = wwap.CodeOf(err)
	}
	carrySame(t, "pack", c["expect"], got)
}

func carryBundle(t *testing.T, _, c carryCase) {
	if made, ok := c["bundle"].(map[string]any); ok {
		n := func(k string) uint64 { return uint64(made[k].(int64)) }
		b := &Bundle{To: made["to"].(string), From: made["sender"].(string), Created: n("created"), Sequence: n("number"), Lifetime: n("lifetime"),
			Age: n("age"), HopLimit: bundleHopLimit, HopCount: n("hops"), Payload: carryHex(t, made["payload"])}
		carrySame(t, "bundle", c["expect"], map[string]any{"bytes": hex.EncodeToString(b.Encode())})
		return
	}
	if again, ok := c["again"].(string); ok {
		// MSH-048: two copies share the source, time, number and the digest of the payload.
		a, errA := ParseBundle(carryHex(t, c["bytes"]))
		b, errB := ParseBundle(carryHex(t, again))
		if errA != nil || errB != nil {
			err := errA
			if err == nil {
				err = errB
			}
			carrySame(t, "bundle", c["expect"], carryErrorOr(err, nil))
			return
		}
		carrySame(t, "bundle", c["expect"], map[string]any{"second_copy": a.Copy() == b.Copy()})
		return
	}
	// Without at the node has no trusted clock, so only the age block counts (MSH-051).
	var now time.Time
	if at, ok := c["at"].(string); ok {
		now = carryTime(t, at)
	}
	var raws [][]byte
	if parts, ok := c["fragments"].([]any); ok {
		for _, x := range parts {
			raws = append(raws, carryHex(t, x))
		}
	} else {
		raws = [][]byte{carryHex(t, c["bytes"])}
	}
	me := c["me"].(string)
	var parsed []*Bundle
	var puts []Put
	for _, raw := range raws {
		b, part, err := ReadBundle(raw, me, now)
		if err != nil {
			carrySame(t, "bundle", c["expect"], carryErrorOr(err, nil))
			return
		}
		parsed = append(parsed, b)
		puts = append(puts, part...)
	}
	if len(parsed) != 1 || parsed[0].Fragment {
		payload, err := JoinFragments(parsed)
		if err != nil {
			carrySame(t, "bundle", c["expect"], carryErrorOr(err, nil))
			return
		}
		if payload == nil { // a part is still missing: nothing has arrived
			carrySame(t, "bundle", c["expect"], map[string]any{"names": []any{}})
			return
		}
		var names []string
		_, _, names, err = ReadPack(payload)
		carrySame(t, "bundle", c["expect"], carryErrorOr(err, map[string]any{"names": carryAny(names)}))
		return
	}
	names, _ := PackNames(puts)
	carrySame(t, "bundle", c["expect"], map[string]any{"names": carryAny(names)})
}

func carryParcel(t *testing.T, file, c carryCase) {
	m := NewMailbox(0)
	var after uint64
	for id, space := range c["space"].(map[string]any) {
		m.ServeWithSpace(id, int(space.(int64)))
	}
	records := file["records"].(map[string]any)
	for i, x := range c["steps"].([]any) {
		s := x.(map[string]any)
		var now time.Time
		if s["at"] != nil {
			now = carryTime(t, s["at"])
		}
		var got map[string]any
		switch s["do"] {
		case "deliver":
			r := m.Offer(records[s["parcel"].(string)].(map[string]any), s["sender"].(string), now)
			got = map[string]any{"status": r.Status}
			if r.Code != nil {
				got = map[string]any{"error": *r.Code}
			}
		case "ask-mailbox":
			region, err := ParseRegion(s["region"].(string))
			if err != nil {
				t.Fatal(err)
			}
			asker, _ := s["asker"].(string)
			limit, paged := s["limit"].(int64)
			room, _ := s["bytes"].(int64)
			if !paged {
				limit = 256
			}
			if s["resume"] != true {
				after = 0
			}
			page, _, err := m.Page(region, asker, after, int(limit), int(room), now)
			after = page.Next
			names := make([]any, len(page.Items))
			for j, w := range page.Items {
				names[j] = w.Name
			}
			answer := map[string]any{"items": names}
			if paged {
				answer["with"], answer["more"] = names[:page.With], page.More
			}
			got = carryErrorOr(err, answer)
		case "received":
			held, err := wwap.CheckRecord(s["record"], "wwap.held")
			if err == nil {
				_, err = m.Delivered(held, textList(s["names"]))
			}
			// MSH-046: the mailbox answers kept to every such record, and shows it to nobody.
			got = carryErrorOr(err, map[string]any{"status": "kept"})
		case "deliver-object":
			r := m.OfferObject(patternOf(t, s["object"]), now)
			got = map[string]any{"status": r.Status}
			if r.Code != nil {
				got = map[string]any{"error": *r.Code}
			}
		case "get-object":
			_, ok := m.GetObject(s["name"].(string), now)
			got = map[string]any{"accepted": ok}
			if !ok {
				got = map[string]any{"error": "NOT_HELD"}
			}
		case "get-by-name":
			name, err := wwap.RecordDigest(records[s["parcel"].(string)].(map[string]any))
			if err != nil {
				t.Fatal(err)
			}
			_, ok := m.GetObject(name, now)
			got = map[string]any{"accepted": ok}
			if !ok {
				got = map[string]any{"error": "NOT_HELD"}
			}
		default:
			t.Fatalf("no counterpart for step %v", s["do"])
		}
		carrySame(t, fmt.Sprintf("step %d, %s", i, s["do"]), s["expect"], got)
	}
}

// carryNames is the list of the group roots: the digests of the decimal texts.
func carryNames(n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = wwap.RawDigest([]byte(strconv.Itoa(i)))
	}
	return names
}

func carryFeed(t *testing.T, _, c carryCase) {
	seen, now := c["seen"].(map[string]any), carryTime(t, c["at"])
	count, _ := counterOf(seen["count"])
	head, err := wwap.CheckRecord(c["head"], "wwap.feed")
	if err != nil {
		t.Fatal(err)
	}
	f := NewFeed(head.Str("issuer"), head.Str("feed_id"))
	f.Head, f.Applied = &FeedHead{Count: count, Root: seen["root"].(string)}, count
	if earlier, ok := c["kept"].([]any); ok {
		var kept []*FeedHead
		for i, x := range earlier {
			r, err := wwap.CheckRecord(x, "wwap.feed")
			if err != nil {
				t.Fatal(err)
			}
			h, err := f.headOf(r, now)
			if err != nil {
				t.Fatal(err)
			}
			kept = append(kept, h)
			if i == 0 {
				f.Head = h
			}
		}
		if len(kept) > 1 {
			f.Twins = kept
		}
	}
	names := carryNames(int(c["names"].(int64)))
	var paths [][]byte
	for _, old := range f.Earlier() {
		if old.Count > 0 && old.Count < uint64(len(names)) {
			paths = append(paths, Path(names, old.Count-1))
		} else {
			paths = append(paths, nil)
		}
	}
	err = f.Offer(head, paths, now)
	if wwap.CodeOf(err) == wwap.NotCurrent && len(f.Twins) > 0 {
		err = nil // MSH-006 keeps both; this case inspects reader state, not a put result.
	}
	for _, i := range c["missing"].([]any) {
		f.Unfetched(uint64(i.(int64)))
	}
	missing := []any{}
	for _, i := range f.Missing {
		missing = append(missing, int64(i))
	}
	for from, to := f.Need(); err == nil && from < to && !slices.Contains(f.Missing, from); from++ {
		err = f.Apply(names[from], from, Path(names, from))
	}
	got := map[string]any{"continues": len(f.Fault) == 0, "missing": missing, "warn": f.State(now) != ""}
	carrySame(t, "feed", c["expect"], carryErrorOr(err, got))
}

func carryHeads(t *testing.T, file, c carryCase) {
	h, store := &Heads{}, map[string][]byte{}
	source := func(name string) ([]byte, bool) { b, ok := store[name]; return b, ok }
	take := func(v any) {
		for _, x := range v.([]any) {
			b := carryHex(t, x)
			store[wwap.RawDigest(b)] = b
		}
	}
	records := file["records"].(map[string]any)
	for i, x := range c["steps"].([]any) {
		s := x.(map[string]any)
		var got map[string]any
		switch s["do"] {
		case "report":
			take(s["tiles"])
			p, err := CheckpointOf(records[s["checkpoint"].(string)].(map[string]any), s["group"].(string))
			if err != nil {
				t.Fatal(err)
			}
			p.Seen = carryTime(t, s["at"])
			_, known, err := h.Offer(p, source)
			status := "kept"
			if known != "" {
				status = "known"
			}
			got = carryErrorOr(err, map[string]any{"status": status})
		case "fetched":
			take(s["tiles"])
			h.Recheck(source)
			got = map[string]any{"accepted": true}
		case "offer-record":
			p, err := TurnOf(records[s["record"].(string)].(map[string]any), "")
			got = carryErrorOr(err, map[string]any{"accepted": true})
			if err == nil {
				got = carryErrorOr(h.OfferTurn(p), map[string]any{"accepted": true})
			}
		case "rescue-begins":
			book, err := PaperOf(records[s["record"].(string)].(map[string]any))
			if err != nil {
				t.Fatal(err)
			}
			start := s["start"].(map[string]any)
			size, err := counterOf(start["size"])
			if err != nil {
				t.Fatal(err)
			}
			got = carryErrorOr(h.BeginRescue(book, size, start["root"].(string), source), map[string]any{"accepted": true})
		case "term-begins":
			term, err := counterOf(s["term"])
			if err != nil {
				t.Fatal(err)
			}
			h.BeginTerm(term)
			got = map[string]any{"accepted": true}
		case "look":
			got = map[string]any{"tell": h.Hidden(nil, carryTime(t, s["at"]))}
		case "reporter-looks":
			p, err := CheckpointOf(records[s["checkpoint"].(string)].(map[string]any), "")
			if err != nil {
				t.Fatal(err)
			}
			got = map[string]any{"tell": h.Hidden(p, carryTime(t, s["at"]))}
		case "list-heads":
			var names []string
			for _, p := range h.Listed() {
				names = append(names, p.Name)
			}
			want := s["expect"].(map[string]any)
			listed := textList(want["listed"]) // the order is free
			slices.Sort(names)
			slices.Sort(listed)
			s = map[string]any{"do": "list-heads", "expect": map[string]any{"listed": carryAny(listed), "proof": want["proof"]}}
			got = map[string]any{"listed": carryAny(names), "proof": len(h.Fault) > 0}
		default:
			t.Fatalf("no counterpart for step %v", s["do"])
		}
		carrySame(t, fmt.Sprintf("step %d, %s", i, s["do"]), s["expect"], got)
	}
}

func carryBook(t *testing.T, file, c carryCase) {
	records := file["records"].(map[string]any)
	paper := func(v any) *BookPaper {
		if name, ok := v.(string); ok {
			v = records[name]
		}
		p, err := PaperOf(v.(map[string]any))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	first := c["of"]
	if first == nil {
		first = "book"
	}
	s := &Shelf{Book: paper(first).Name, Terms: map[string]*BookPaper{}}
	for _, x := range c["listed"].([]any) {
		p := paper(x)
		s.Terms[p.Name] = p
	}
	// other_terms is how many further book records the shelf already lists (MSH-044, at most 1,024).
	if n, ok := c["other_terms"].(int64); ok {
		for i := int64(0); i < n; i++ {
			name := fmt.Sprintf("another %d", i)
			s.Terms[name] = &BookPaper{Name: name, Type: "wwap.book"}
		}
	}
	// given lists consents the shelf already has, beside the ones that arrive with this record.
	if given, ok := c["given"].([]any); ok {
		for _, x := range given {
			p := paper(x)
			s.Terms[p.Name] = p
		}
	}
	var with []*BookPaper
	for _, key := range []string{"consents", "statements"} {
		list, _ := c[key].([]any)
		for _, x := range list {
			with = append(with, paper(x))
		}
	}
	err := s.Admit(paper(c["record"]), with)
	carrySame(t, "book", c["expect"], carryErrorOr(err, map[string]any{"accepted": true}))
}

// Tests beside the vectors.

var carryNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func carryID(n int) string { return wwap.RawDigest([]byte("identity " + strconv.Itoa(n))) }

// carryRecords makes records whose form this row does not check.
func carryRecords(n int) (out []map[string]any) {
	for i := range n {
		out = append(out, map[string]any{"type": "wwap.listing", "version": int64(1), "issuer": carryID(i), "n": int64(i), "withdrawn": i == n-1})
	}
	return out
}

func carryCode(t *testing.T, what, want string, err error) {
	t.Helper()
	if got := wwap.CodeOf(err); got != want {
		t.Errorf("%s: %q expected, got %q (%v)", what, want, got, err)
	}
}

func TestCarryPackRoundTrip(t *testing.T) {
	asked := map[string]int{}
	evidence := func(ids []string) map[string]any {
		for _, id := range ids {
			asked[id]++
		}
		return map[string]any{"identity_records": []any{}, "delegations": []any{}, "revocations": []any{}}
	}
	records := append(carryRecords(39), carryRecords(3)...)
	puts, err := FillPuts(records, [][]byte{{1}, bytes.Repeat([]byte{2}, packMaxObject)}, evidence)
	if err != nil || len(puts) != 3 || puts[0].Records[0]["withdrawn"] != true {
		t.Fatalf("%d frames, %v", len(puts), err)
	}
	if len(asked) != 39 || asked[carryID(1)] != 1 {
		t.Errorf("evidence of %d signers", len(asked))
	}
	list, err := PackList(carryID(0), puts, carryNow, carryNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	var w bytes.Buffer
	carryCode(t, "a list that is not signed", wwap.BindingMismatch, WritePack(&w, puts, list))
	list["signatures"] = carrySignature()
	if err := WritePack(&w, puts, list); err != nil {
		t.Fatal(err)
	}
	got, status, names, err := ReadPack(w.Bytes())
	if err != nil || status != PackComplete || len(got) != 4 || len(names) != 44 {
		t.Errorf("%d frames, %d names, %s, %v", len(got), len(names), status, err)
	}
	carryCode(t, "a list over other frames", wwap.BindingMismatch, WritePack(&w, puts[:2], list))
	carryCode(t, "nothing to write", wwap.Malformed, WritePack(&w, nil, nil))
	carryCode(t, "17 records", wwap.Malformed, WritePack(&w, []Put{{Records: carryRecords(17)}}, nil))
	carryCode(t, "too many bytes", wwap.TooLarge, WritePack(&w, []Put{{Objects: slices.Repeat([][]byte{make([]byte, packMaxObject)}, 5)}}, nil))
	carryCode(t, "an object that is too long", wwap.TooLarge, WritePack(&w, []Put{{Objects: [][]byte{make([]byte, packMaxObject+1)}}}, nil))
}

func TestCarryBundleForms(t *testing.T) {
	if crcC([]byte("123456789")) != 0xE3069283 || crc16x25([]byte("123456789")) != 0x906E {
		t.Fatal("a checksum does not give its published check value")
	}
	r := map[string]any{"type": "wwap.node", "version": int64(1), "expires_at": wwap.FormatInstant(carryNow.Add(time.Hour))}
	puts := []Put{{Records: []map[string]any{r}}, {Objects: [][]byte{{7}}}}
	b, err := NewBundle(carryID(1), carryID(2), puts, false, carryNow, true, 9)
	if err != nil || b.Lifetime != 3600_000 {
		t.Fatalf("lifetime %d, %v", b.Lifetime, err)
	}
	read := func(raw []byte, at time.Time) error { _, _, err := ReadBundle(raw, carryID(1), at); return err }
	raw := b.Encode()
	c, got, err := ReadBundle(raw, carryID(1), carryNow)
	if err != nil || len(got) != 2 || c.From != carryID(2) || c.Copy() != b.Copy() {
		t.Errorf("%d frames from %.20s, %v", len(got), c.From, err)
	}
	carryCode(t, "at its end", "", read(raw, carryNow.Add(time.Hour)))
	carryCode(t, "after its end", wwap.NotCurrent, read(raw, carryNow.Add(time.Hour+time.Millisecond)))
	carryCode(t, "just before its end", "", read(raw, carryNow.Add(time.Hour-time.Millisecond)))
	noClock, _ := NewBundle(carryID(1), carryID(2), puts, false, carryNow, false, 10)
	carryCode(t, "without a clock only the age counts", "", read(noClock.Encode(), carryNow.Add(9000*time.Hour)))
	noClock.Age = noClock.Lifetime + 1
	carryCode(t, "without a clock, too old", wwap.NotCurrent, read(noClock.Encode(), carryNow))
	_, err = NewBundle(carryID(1), carryID(2), puts, false, carryNow.Add(time.Hour), true, 1)
	carryCode(t, "an expired record inside", wwap.NotCurrent, err)

	// A further block of another sender goes before the payload block.
	end := len(raw) - 1 - len(encodeBlock(blockPayload, 1, b.Payload))
	with := func(block []byte) []byte { return slices.Concat(raw[:end], block, raw[end:]) }
	plain := []byte{0x85, 0x18, 0xc8, 0x05, 0x00, 0x00, 0x41, 0x01} // type 200, number 5, no checksum
	sum := []byte{0x86, 0x06, 0x05, 0x00, 0x01, 0x41, 0x01}
	sum = binary.BigEndian.AppendUint16(append(sum, 0x42), crc16x25(sum, []byte{0x42, 0, 0}))
	carryCode(t, "a further block", "", read(with(plain), carryNow))
	carryCode(t, "a further block with CRC-16", "", read(with(sum), carryNow))
	sum[len(sum)-1] ^= 1
	carryCode(t, "a wrong CRC-16", wwap.Malformed, read(with(sum), carryNow))
	plain[4] = blockDeleteFlag
	carryCode(t, "a block that asks to delete", wwap.Malformed, read(with(plain), carryNow))
	plain[4], plain[3] = 0, 2
	carryCode(t, "a number twice", wwap.Malformed, read(with(plain), carryNow))
	carryCode(t, "a number that is not the shortest", wwap.Malformed, read(with([]byte{0x85, 0x18, 0x17, 0x05, 0, 0, 0x41, 0x01}), carryNow))
	carryCode(t, "a second age", wwap.Malformed, read(with(encodeBlock(blockAge, 9, []byte{0})), carryNow))
}

// carryFragment writes one part of a bundle, as a node on the way can do.
func carryFragment(b *Bundle, from, to int) []byte {
	p := []byte{0x8b, 0x07, 0x01, 0x02}
	p = appendEndpoint(p, nodeEndpoint(b.To, "/msg"))
	p = appendEndpoint(p, nodeEndpoint(b.From, "/"))
	p = appendEndpoint(p, "dtn:none")
	p = cborHead(p, cborArray, 2)
	for _, n := range []uint64{b.Created, b.Sequence, b.Lifetime, uint64(from), uint64(len(b.Payload))} {
		p = cborHead(p, cborUint, n)
	}
	return slices.Concat([]byte{0x9f}, withCRC(p), encodeBlock(blockAge, 2, []byte{0}), encodeBlock(blockHops, 3, []byte{0x82, 0x18, 0x20, 0}),
		encodeBlock(blockPayload, 1, b.Payload[from:to]), []byte{0xff})
}

func TestCarryFragments(t *testing.T) {
	b, err := NewBundle(carryID(1), carryID(2), []Put{{Objects: [][]byte{make([]byte, 1000)}}}, false, carryNow, true, 1)
	if err != nil {
		t.Fatal(err)
	}
	var parts []*Bundle
	copies := map[string]bool{}
	for _, cut := range [][2]int{{900, len(b.Payload)}, {0, 500}, {400, 1000}} {
		f, puts, err := ReadBundle(carryFragment(b, cut[0], cut[1]), carryID(1), carryNow)
		if err != nil || !f.Fragment || puts != nil {
			t.Fatalf("fragment %v: %v", cut, err)
		}
		if got, err := JoinFragments(parts); got != nil || err != nil {
			t.Errorf("%d parts gave %d bytes, %v", len(parts), len(got), err)
		}
		parts = append(parts, f)
		copies[f.Copy()] = true
	}
	if got, err := JoinFragments(parts); err != nil || !bytes.Equal(got, b.Payload) || len(copies) != 3 {
		t.Errorf("%d of %d bytes, %d copies, %v", len(got), len(b.Payload), len(copies), err)
	}
	parts[0].Total++
	_, err = JoinFragments(parts)
	carryCode(t, "parts of two bundles", wwap.BindingMismatch, err)
}

func carryFrame(t *testing.T, op byte, body map[string]any) []byte {
	t.Helper()
	f, err := wwap.EncodeFrame(&wwap.Frame{Op: op, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestCarryParcelRules(t *testing.T) {
	to, end := carryID(1), carryNow.Add(time.Hour)
	put, err := PutFrame(Put{Objects: [][]byte{{1}}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewParcel(to, put, false, carryNow, carryNow.Add(90*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	p, err := OpenParcel(r, carryNow)
	if err != nil || p.IsError() || !p.Expires.Equal(carryNow.Add(parcelMaxLife)) {
		t.Errorf("%+v, %v", p, err)
	}
	private := carryFrame(t, frameQuote, map[string]any{"record": map[string]any{"expires_at": wwap.FormatInstant(end)}})
	_, err = NewParcel(to, private, false, carryNow, end)
	carryCode(t, "a private record in the open", "NOT_WANTED", err)
	r, err = NewParcel(to, private, true, carryNow, end.Add(time.Hour))
	carryCode(t, "both sides agreed", "", err)
	r["expires_at"] = wwap.FormatInstant(end.Add(time.Second))
	_, err = OpenParcel(r, carryNow)
	carryCode(t, "a receiver does not check the record inside", "", err)
	_, err = NewParcel(to, carryFrame(t, frameLookup, map[string]any{}), true, carryNow, end)
	carryCode(t, "a question with a nonce", "NOT_WANTED", err)
	r, err = SealedParcel(to, []byte("not a frame"), "urn:example:seal/1", carryNow, end)
	carryCode(t, "a sealed message", "", err)
	r["seal"] = nil
	_, err = OpenParcel(r, carryNow)
	carryCode(t, "no frame and no seal", wwap.Malformed, err)
	_, err = SealedParcel(to, make([]byte, parcelMaxFrame+1), "urn:example:seal/1", carryNow, end)
	carryCode(t, "too large for a parcel", wwap.TooLarge, err)
	large := carryFrame(t, frameQuote, map[string]any{"input": strings.Repeat("A", 300_000)})
	_, err = FileParcel(to, large, "", false, carryNow, end)
	carryCode(t, "a private file in the open", "NOT_WANTED", err)
	r, err = FileParcel(to, large, "", true, carryNow, end)
	carryCode(t, "a file beside the parcel", "", err)
	r["file"].(map[string]any)["count"] = "3"
	_, err = OpenParcel(r, carryNow)
	carryCode(t, "count and size", wwap.BindingMismatch, err)
	r["file"] = nil
	_, err = OpenParcel(r, carryNow)
	carryCode(t, "neither frame nor file", wwap.BindingMismatch, err)
}

// TestCarryMailboxStore: 40 parcels, a delivery of 20 with tiles, and a restart.
func TestCarryMailboxStore(t *testing.T) {
	m, to := NewMailbox(1<<20), carryID(1)
	m.Serve(to)
	var names []string
	for i := range 40 {
		put, _ := PutFrame(Put{Objects: [][]byte{{byte(i)}}})
		r, err := NewParcel(to, put, false, carryNow, carryNow.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		got := m.Offer(r, "g"+strconv.Itoa(i%4), carryNow)
		if got.Status != "kept" {
			t.Fatal(*got.Code)
		}
		names = append(names, got.Name)
	}
	odd := []string{}
	for i := 1; i < 40; i += 2 {
		odd = append(odd, names[i])
	}
	list, err := PackList(to, nil, carryNow, carryNow.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	list["count"], list["to"], list["root"], list["state"] = "20", "20", Root(odd), "delivered"
	held := &wwap.Record{Type: "wwap.held", Version: 1, Obj: list}
	if gone, err := m.Delivered(held, nil); len(gone) != 0 || err != nil {
		t.Errorf("%d names came from nowhere, %v", len(gone), err)
	}
	tiles := map[string][]byte{}
	for i := 0; i < 20; i += tileNames {
		joined, _ := digests(odd)
		low := joined[i*nameBytes : min(i+tileNames, 20)*nameBytes]
		top := Path(odd, 0)[tileNames*nameBytes:]
		tiles[wwap.RawDigest(low)], tiles[wwap.RawDigest(top)] = low, top
	}
	set := SetNames(held, func(name string) ([]byte, bool) { b, ok := tiles[name]; return b, ok })
	if gone, err := m.Delivered(held, set); len(gone) != 20 || err != nil {
		t.Errorf("%d of 20 delivered, %v", len(gone), err)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	again := &Mailbox{}
	if err := json.Unmarshal(b, again); err != nil {
		t.Fatal(err)
	}
	left, mine, err := again.Ask(OfKey(KeyOf("to", to)), to, 10, carryNow)
	if len(left) != 15 || !mine || err != nil || left[0].Position != 10 {
		t.Errorf("%d parcels after the restart, %v", len(left), err)
	}
	v, _ := wwap.ParseStrict(left[0].Record)
	if name, _ := wwap.RecordDigest(v.(map[string]any)); name != left[0].Name {
		t.Error("a stored parcel changed")
	}
	again.Expire(carryNow.Add(time.Hour))
	if box := again.Boxes[boxKey(to)]; len(box.Waiting)+len(box.Gone) != 0 {
		t.Error("something is left after the end")
	}
}

// carrySignature has the form of a signature. No test here checks one.
func carrySignature() []any {
	return []any{map[string]any{"suite": "urn:example:form-only/1", "key_id": "k" + strings.Repeat("0", 32), "value": "AAAA"}}
}

func carryHead(t *testing.T, id string, revision int, names []string) *wwap.Record {
	t.Helper()
	r, err := wwap.CheckRecord(map[string]any{"type": "wwap.feed", "version": int64(1), "issuer": carryID(1), "feed_id": id, "revision": strconv.Itoa(revision),
		"count": strconv.Itoa(len(names)), "root": Root(names), "withdrawn": false, "issued_at": wwap.FormatInstant(carryNow),
		"expires_at": wwap.FormatInstant(carryNow.Add(time.Hour)), "signatures": carrySignature()}, "wwap.feed")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCarryFeedRevisions(t *testing.T) {
	names := carryNames(20)
	head := func(revision, count int, id string) *wwap.Record { return carryHead(t, id, revision, names[:count]) }
	f := NewFeed(carryID(1), "a")
	if f.State(carryNow) != FeedNoHead {
		t.Error("a new reader has no head")
	}
	carryCode(t, "another feed", wwap.BindingMismatch, f.Offer(head(5, 3, "b"), nil, carryNow))
	f.Head = &FeedHead{Name: "x", Revision: 5, Count: 3, Root: Root(names[:3]), Expires: carryNow.Add(time.Hour)}
	carryCode(t, "a lower revision", wwap.NotCurrent, f.Offer(head(4, 2, "a"), nil, carryNow))
	carryCode(t, "the same revision again", wwap.NotCurrent, f.Offer(head(5, 4, "a"), nil, carryNow))
	if f.State(carryNow) != FeedTwins {
		t.Error("two heads with one revision are not shown")
	}
	carryCode(t, "tiles that prove nothing", wwap.BindingMismatch, f.Offer(head(6, 20, "a"), nil, carryNow))
	carryCode(t, "a path for one of the two", wwap.BindingMismatch, f.Offer(head(6, 20, "a"), [][]byte{Path(names, 2)}, carryNow))
	carryCode(t, "a higher revision ends it", "", f.Offer(head(6, 20, "a"), [][]byte{Path(names, 2), Path(names, 3)}, carryNow))
	for i := range uint64(20) {
		if err := f.Apply(names[i], i, Path(names, i)); err != nil {
			t.Fatal(err)
		}
	}
	if f.State(carryNow) != "" || f.State(carryNow.Add(time.Hour)) != FeedExpired {
		t.Errorf("state %q", f.State(carryNow))
	}
	if err := f.Offer(head(7, 19, "a"), nil, carryNow); err != nil || f.State(carryNow) != FeedFault || len(f.Fault) != 2 {
		t.Errorf("a shorter list: %v, %q", err, f.State(carryNow))
	}
	if from, to := FeedRange(1500); from != 476 || to != 1500 {
		t.Errorf("a holder keeps %d to %d", from, to)
	}
}

// TestCarryReport: who relied on a checkpoint offers it until it is listed.
func TestCarryReport(t *testing.T) {
	names := carryNames(40)
	point := func(size int, list []string) *Checkpoint {
		return &Checkpoint{Name: strconv.Itoa(size) + list[size-1], Size: uint64(size), Root: Root(list[:size]), IssuedAt: carryNow, Group: strconv.Itoa(size)}
	}
	store := map[string][]byte{}
	path := Path(names, 16)
	low, top := path[:tileNames*nameBytes], path[tileNames*nameBytes:]
	tiles := func(name string) ([]byte, bool) { b, ok := store[name]; return b, ok }
	own, long := point(17, names), point(40, names)
	other := slices.Clone(names)
	other[3] = carryID(1)
	check := func(what string, listed []*Checkpoint, offer, conflict bool) {
		t.Helper()
		if o, c := ShouldReport(own, listed, tiles); o != offer || (c != "") != conflict {
			t.Errorf("%s: offer %v, conflict %q", what, o, c)
		}
	}
	check("nothing listed", nil, true, false)
	check("its own is listed", []*Checkpoint{own}, false, false)
	check("another with the same length", []*Checkpoint{point(17, other)}, true, true)
	check("no tiles yet", []*Checkpoint{long}, true, false)

	h := &Heads{}
	h.Offer(own, tiles)
	h.Offer(long, tiles)
	if _, wanted := h.Recheck(tiles); len(wanted) != 1 || wanted[0] != long.Root {
		t.Errorf("the root is the first tile to fetch, not %v", wanted)
	}
	store[wwap.RawDigest(top)] = top
	if _, wanted := h.Recheck(tiles); len(wanted) != 1 || wanted[0] != wwap.RawDigest(low) {
		t.Errorf("then the tile below it, not %v", wanted)
	}
	store[wwap.RawDigest(low)] = low
	b, _ := json.Marshal(h)
	again := &Heads{}
	if err := json.Unmarshal(b, again); err != nil {
		t.Fatal(err)
	}
	if dropped, wanted := again.Recheck(tiles); len(dropped) != 1 || len(wanted) != 0 || again.Main.Name != long.Name || len(again.Loose) != 0 {
		t.Errorf("after a restart: dropped %v, wanted %v", dropped, wanted)
	}
	check("a longer one is listed", []*Checkpoint{long}, false, false)
}

// TestCarryCrowding shows what MSH-065 leaves open. A dishonest book signs 17 covered
// checkpoints of one history, reports them from 17 address groups and keeps the tiles
// back. Then a victim that was shown another, shorter history cannot report it.
func TestCarryCrowding(t *testing.T) {
	names := carryNames(200)
	other := slices.Clone(names)
	other[25] = carryID(1)
	store := map[string][]byte{}
	tiles := func(name string) ([]byte, bool) { b, ok := store[name]; return b, ok }
	point := func(list []string, size int, group string) *Checkpoint {
		return &Checkpoint{Name: group, Size: uint64(size), Root: Root(list[:size]), IssuedAt: carryNow, Group: group}
	}
	h := &Heads{}
	for i := range 17 {
		if _, _, err := h.Offer(point(names, 100+i, "book "+strconv.Itoa(i)), tiles); err != nil {
			t.Fatal(err)
		}
	}
	_, _, err := h.Offer(point(other, 40, "victim"), tiles)
	carryCode(t, "a victim with a shorter history", wwap.Busy, err)
	// A victim with a longer history has the tiles itself and is heard.
	path := Path(other, 99)
	for b := path; len(b) > 0; b = b[min(tileNames*nameBytes, len(b)):] {
		tile := b[:min(tileNames*nameBytes, len(b))]
		store[wwap.RawDigest(tile)] = tile
	}
	_, _, err = h.Offer(point(other, 200, "second victim"), tiles)
	if err != nil || len(h.Fault) != 2 {
		t.Errorf("a victim with a longer history: %v, fault %v", err, h.Fault)
	}
}

// TestCarryCovered reads the cosigns of the vector file.
func TestCarryCovered(t *testing.T) {
	records := carryFile(t, "books")["records"].(map[string]any)
	book, _ := PaperOf(records["book"].(map[string]any))
	s := &Shelf{Book: book.Name, Terms: map[string]*BookPaper{book.Name: book}}
	c := &BookPaper{Type: "wwap.checkpoint", Name: "c", Book: book.Name, Signer: book.Writers[0]}
	var cosigns []*BookPaper
	for i, want := range []bool{false, false, false, true} {
		if got := s.Covered(c, cosigns); got != want {
			t.Errorf("%d members: %v", i, got)
		}
		cosigns = append(cosigns, &BookPaper{Type: "wwap.cosign", Kind: "checkpoint", Subject: "c", Book: book.Name, Signer: book.Members[i]})
	}
}

// Inputs from a stranger, changed at random. Nothing may panic, hang or use more
// memory than the length of the input justifies.

const (
	carryChanges  = 20000
	carryPerInput = 2 * time.Second
	carryMemFixed = 64 << 10
	carryMemByte  = 100 // bytes allocated in total for each byte of input
)

type carryUse struct {
	slowest time.Duration
	ratio   float64 // most bytes allocated for each byte of input above the fixed part
	read    int     // inputs that were accepted
	most    int     // limit in place of carryMemByte
}

// carryAllocated counts all bytes that were ever allocated, also those that were
// freed again. So the real use of a reader is lower.
func carryAllocated() uint64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.TotalAlloc
}

// measure runs one reader and checks time and memory.
func (u *carryUse) measure(t *testing.T, what string, input []byte, read func() error) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("%s panics: %v\ninput %.2000x", what, p, input)
		}
	}()
	before, start := carryAllocated(), time.Now()
	err := read()
	took, used := time.Since(start), carryAllocated()-before
	if err == nil {
		u.read++
	}
	u.slowest = max(u.slowest, took)
	if used > carryMemFixed {
		u.ratio = max(u.ratio, float64(used-carryMemFixed)/float64(len(input)+1))
	}
	// This computer is overloaded, so the limit is wide: 10 s more for each MiB.
	if took > carryPerInput+time.Duration(len(input))*10*time.Microsecond || used > uint64(carryMemFixed+cmp.Or(u.most, carryMemByte)*len(input)) {
		t.Fatalf("%s: %v and %d bytes for an input of %d bytes\ninput %.2000x", what, took, used, len(input), input)
	}
}

// carryChange makes 1 to 4 random changes to a copy of b.
func carryChange(rnd *rand.Rand, b, other []byte) []byte {
	b = bytes.Clone(b)
	for range 1 + rnd.IntN(4) {
		if len(b) == 0 {
			return b
		}
		i := rnd.IntN(len(b))
		n := min(1+rnd.IntN(16), len(b)-i)
		switch rnd.IntN(8) {
		case 0: // one bit
			b[i] ^= 1 << rnd.IntN(8)
		case 1: // one byte, often an extreme one
			b[i] = []byte{0, 0x1b, 0x3b, 0x5b, 0x7b, 0x9b, 0x9f, 0xbb, 0xdb, 0xff, byte(rnd.Uint32())}[rnd.IntN(11)]
		case 2: // the end is missing
			b = b[:i]
		case 3: // some bytes are missing
			b = slices.Delete(b, i, i+n)
		case 4: // some bytes occur twice
			b = slices.Insert(b, i, bytes.Clone(b[i:i+n])...)
		case 5: // a very large number
			copy(b[i:], bytes.Repeat([]byte{0xff}, n))
		case 6: // a part of another input
			j := rnd.IntN(len(other))
			b = slices.Insert(b, i, other[j:min(j+rnd.IntN(200), len(other))]...)
		case 7: // JSON that opens something
			b = slices.Insert(b, i, []byte(strings.Repeat([]string{"[", `{"a":`, `[[],`, `"\\u`, "9"}[rnd.IntN(5)], 1+rnd.IntN(100)))...)
		}
	}
	return b
}

// carryPackAgain puts right lengths into the headers, so that a change in a body
// comes as far as the JSON reader.
func carryPackAgain(rnd *rand.Rand, pack []byte, other []byte) []byte {
	var out []byte
	for len(pack) >= packFrameHeader {
		n := min(int(binary.BigEndian.Uint32(pack[8:])), len(pack)-packFrameHeader)
		body := pack[packFrameHeader : packFrameHeader+n]
		if rnd.IntN(2) == 0 {
			body = carryChange(rnd, body, other)
		}
		out = binary.BigEndian.AppendUint32(append(out, pack[:8]...), uint32(len(body)))
		out = append(out, body...)
		pack = pack[packFrameHeader+n:]
	}
	return out
}

// carryBundleAgain changes the content of the blocks and computes the checksums
// again, so that a change comes behind the checksum.
func carryBundleAgain(rnd *rand.Rand, b *Bundle, pack []byte) []byte {
	x := *b
	x.Payload = pack
	raw := x.Encode()
	primary := len(raw) - 2 - len(encodeBlock(blockAge, 2, cborHead(nil, cborUint, x.Age))) -
		len(encodeBlock(blockHops, 3, []byte{0x82, 0x18, 0x20, byte(x.HopCount)})) - len(encodeBlock(blockPayload, 1, pack))
	blocks := [][]byte{raw[1 : 1+primary-5], {0x86, 7, 2, 0, 2, 0x43, 0x19, 3, 0xe8}, {0x86, 10, 3, 0, 2, 0x44, 0x82, 0x18, 0x20, 3},
		{0x86, 0x18, 0xc8, 9, 0, 2, 0x43, 1, 2, 3}, append(cborHead([]byte{0x86, 1, 1, 0, 2}, cborBytes, uint64(len(pack))), pack...)}
	if rnd.IntN(2) == 0 { // otherwise only the payload is changed
		i := rnd.IntN(len(blocks))
		blocks[i] = carryChange(rnd, blocks[i], raw)
	}
	out := []byte{0x9f}
	for _, p := range blocks {
		out = append(out, withCRC(bytes.Clone(p))...)
	}
	return append(out, 0xff)
}

func TestCarryChangedInputs(t *testing.T) {
	var packs, bundles [][]byte
	for _, x := range carryFile(t, "packs")["cases"].([]any) {
		if b := carryHex(t, x.(carryCase)["bytes"]); len(b) > 0 {
			packs = append(packs, b)
		}
	}
	me := ""
	for _, x := range carryFile(t, "bundles")["cases"].([]any) {
		if s, ok := x.(carryCase)["bytes"]; ok && x.(carryCase)["again"] == nil {
			bundles, me = append(bundles, carryHex(t, s)), x.(carryCase)["me"].(string)
		}
	}
	model, err := ParseBundle(bundles[0])
	if err != nil {
		t.Fatal(err)
	}
	now := bundleEpoch.Add(time.Duration(model.Created) * time.Millisecond)
	rnd := rand.New(rand.NewPCG(20261223, 1))
	var u carryUse
	packsRead, bundlesRead, deep := 0, 0, 0 // deep: bundles that got past the checksums
	for i := range carryChanges {
		pack, bundle := packs[rnd.IntN(len(packs))], bundles[rnd.IntN(len(bundles))]
		var input []byte
		switch i % 4 {
		case 0:
			input = carryChange(rnd, pack, bundle)
		case 1:
			input = carryChange(rnd, bundle, pack)
		case 2:
			input = carryPackAgain(rnd, pack, bundle)
		case 3:
			input = carryBundleAgain(rnd, model, carryPackAgain(rnd, pack, bundle))
		}
		u.measure(t, "pack or bundle reader", input, func() error { // together, because the counter is slow
			_, _, _, err := ReadPack(input)
			if err == nil {
				packsRead++
			}
			x, _, err := ReadBundle(input, me, now)
			if err == nil {
				bundlesRead++
			}
			if x != nil {
				deep++
			}
			return err
		})
	}
	t.Logf("%d changed inputs, each to both readers", carryChanges)
	t.Logf("%d read as packs, %d as bundles, %d are bundles of good form", packsRead, bundlesRead, deep)
	t.Logf("both readers for one input: slowest %v, at most %.0f bytes for one byte", u.slowest, u.ratio)
	if packsRead == 0 || bundlesRead == 0 || deep < carryChanges/20 {
		t.Error("the changes do not reach the inner checks")
	}
}

// TestCarryLargestFrames uses the worst content that I can think of at full length.
func TestCarryLargestFrames(t *testing.T) {
	head := []byte{'W', 'W', 'A', 'P', packFrameVersion, packPutOperation, 0, 0}
	for _, item := range []string{"[]", "{}", `{"a":0}`, "0", `""`, `[[[[[[[[[[0]]]]]]]]]]`} {
		body := `{"evidence":{"delegations":[],"identity_records":[{"a":[` + strings.TrimSuffix(strings.Repeat(item+",", (packMaxBody-200)/(len(item)+1)), ",") +
			`]}],"revocations":[]},"objects":["AA"],"receipt":false,"records":[]}`
		input := append(binary.BigEndian.AppendUint32(bytes.Clone(head), uint32(len(body))), body...)
		var u carryUse
		u.measure(t, "pack reader", input, func() error { _, _, _, err := ReadPack(input); return err })
		t.Logf("%d bytes of %s: %v, %.0f bytes for one byte, read %d", len(input), item, u.slowest, u.ratio, u.read)
	}
	deep := slices.Concat([]byte{0x9f, 0x89, 7, 0, 2, 0x82, 0x18, 0x63}, bytes.Repeat([]byte{0x81}, 1<<20), []byte{0})
	var u carryUse
	u.measure(t, "bundle reader", deep, func() error { _, _, err := ReadBundle(deep, "", carryNow); return err })
	if u.read != 0 {
		t.Error("an endpoint of a million levels was accepted")
	}
}
