package mesh

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Tests from the first review of parcels, feeds, books and packs. Each of them failed on the code
// before that review, except those that name something new.

// ---- packs ----

func TestCarryListIsSigned(t *testing.T) { // MSH-049
	puts := []Put{{Objects: [][]byte{{1}}}}
	names, _ := PackNames(puts)
	list := map[string]any{"type": "wwap.held", "version": int64(1), "of": map[string]any{"kind": "set"}, "count": "1", "root": Root(names)}
	first, _ := PutFrame(puts[0])
	last, err := PutFrame(Put{Records: []map[string]any{list}})
	if err != nil {
		t.Fatal(err)
	}
	_, status, names, err := ReadPack(append(first, last...))
	if status != PackUnknown || len(names) != 2 || err != nil {
		t.Errorf("a list without form and signature: %s, %d names, %v", status, len(names), err)
	}
}

func TestCarryFillPuts(t *testing.T) { // MSH-021, MSH-022, MSH-049
	size, asked := 140_000, []string{}
	evidence := func(ids []string) map[string]any {
		asked = append(asked, ids...)
		ev := newEvidence()
		for _, id := range ids {
			ev["identity_records"] = append(ev["identity_records"].([]any), map[string]any{"identity": id, "x": strings.Repeat("A", size)})
		}
		return ev
	}
	check := func(what string, records []map[string]any, objects [][]byte, frames, withEvidence int) {
		t.Helper()
		puts, err := FillPuts(records, objects, evidence)
		if err != nil {
			t.Fatal(err)
		}
		var w bytes.Buffer
		if err := WritePack(&w, puts, nil); err != nil {
			t.Errorf("%s: %v", what, err)
			return
		}
		got, _, names, err := ReadPack(w.Bytes())
		n := 0
		for _, p := range got {
			n += len(p.Evidence["identity_records"].([]any))
		}
		if err != nil || len(names) != len(records)+len(objects) || len(got) != frames || n != withEvidence {
			t.Errorf("%s: %d frames, %d names, evidence of %d, %v", what, len(got), len(names), n, err)
		}
	}
	check("32 signers with 140,000 bytes of evidence each", carryRecords(32), nil, 3, 32)
	size = packMaxBody
	check("evidence that no frame can hold", carryRecords(2), nil, 1, 0)
	check("four of the largest objects in one frame", nil, slices.Repeat([][]byte{make([]byte, packMaxObject)}, 5), 2, 0)
	size, asked = 1, nil
	check("an acceptance", []map[string]any{{"type": "wwap.acceptance", "version": int64(1), "caller": carryID(1), "audience": carryID(2)}}, nil, 1, 1)
	if len(asked) != 1 || asked[0] != carryID(1) {
		t.Errorf("the signer of an acceptance is its caller, not %.40v", asked)
	}
}

// TestCarryPackLimits: the last size that fits and the first that does not.
func TestCarryPackLimits(t *testing.T) { // MSH-021, MSH-022
	full := slices.Repeat([][]byte{make([]byte, packMaxObject)}, 4)
	_, err := PutFrame(Put{Objects: full})
	carryCode(t, "1,048,576 bytes", "", err)
	_, err = PutFrame(Put{Objects: append(full, []byte{1})})
	carryCode(t, "one byte more", wwap.TooLarge, err)
	const before, behind = `{"evidence":{"delegations":[],"identity_records":[{"a":"`, `"}],"revocations":[]},"objects":["AA"],"receipt":false,"records":[]}`
	for more, want := range []string{"", wwap.TooLarge} {
		body := before + strings.Repeat("x", packMaxBody+more-len(before)-len(behind)) + behind
		frame := binary.BigEndian.AppendUint32([]byte{'W', 'W', 'A', 'P', packFrameVersion, packPutOperation, 0, 0}, uint32(len(body)))
		_, _, _, err := ReadPack(append(frame, body...))
		carryCode(t, fmt.Sprintf("a body of %d bytes", len(body)), want, err)
	}
	for body, want := range map[string]string{
		`{"evidence":{"delegations":[],"identity_records":[],"revocations":[]},"objects":["AA"],"receipt":false,"records":[]}`:        "",
		`{"evidence":{"delegations":[],"identity_records":[],"revocations":[],"x":[]},"objects":["AA"],"receipt":false,"records":[]}`: wwap.Malformed,
		`{"evidence":{"delegations":[],"identity_records":[],"revocations":[]},"objects":["AA"],"receipt":false,"records":[],"x":0}`:  wwap.Malformed,
		`{"evidence":{"delegations":[],"identity_records":[],"revocations":[]},"objects":["AA"],"receipt":false, "records":[]}`:       wwap.Malformed,
		`{"evidence":{"delegations":[],"identity_records":[],"revocations":[]},"objects":["AA"],"records":[],"receipt":false}`:        wwap.Malformed,
		`{"evidence":{"delegations":[],"identity_records":[],"revocations":[]},"objects":["AB"],"receipt":false,"records":[]}`:        wwap.Malformed,
	} {
		_, _, _, err := ReadPack(append(binary.BigEndian.AppendUint32([]byte{'W', 'W', 'A', 'P', packFrameVersion, packPutOperation, 0, 0}, uint32(len(body))), body...))
		carryCode(t, body, want, err)
	}
	flagged, _ := PutFrame(Put{Objects: [][]byte{{1}}})
	flagged[6] = 1
	_, _, _, err = ReadPack(flagged)
	carryCode(t, "a flag in the first byte", wwap.Malformed, err)
}

// TestCarryPrivate: nothing private goes where a carrier can read it (MSH-047).
func TestCarryPrivate(t *testing.T) {
	private := map[string]any{"type": "wwap.acceptance", "version": int64(1), "caller": carryID(1)}
	public := map[string]any{"type": "wwap.node", "version": int64(1), "issuer": carryID(1)}
	for _, c := range []struct {
		r      map[string]any
		agreed bool
		want   string
	}{{private, false, wwap.NotWanted}, {private, true, ""}, {public, false, ""}} {
		puts := []Put{{Objects: [][]byte{{1}}}, {Records: []map[string]any{public, c.r}}}
		_, err := NewBundle(carryID(2), carryID(1), puts, c.agreed, carryNow, true, 1)
		carryCode(t, "a bundle", c.want, err)
		f, _ := PutFrame(puts[1])
		_, err = NewParcel(carryID(2), f, c.agreed, carryNow, carryNow.Add(time.Hour))
		carryCode(t, "a parcel", c.want, err)
	}
	if got := PrivateTypes([]Put{{Records: []map[string]any{private, public, private}}}); !slices.Equal(got, []string{"wwap.acceptance"}) {
		t.Errorf("private types %v", got)
	}
}

// ---- bundles ----

func TestCarryBundleCopy(t *testing.T) { // MSH-048
	make1 := func(content byte) *Bundle {
		b, err := NewBundle(carryID(1), carryID(2), []Put{{Objects: [][]byte{{content}}}}, false, carryNow, true, 1)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if make1(1).Copy() != make1(1).Copy() || make1(1).Copy() == make1(2).Copy() {
		t.Error("a false bundle with the same source, time and number passes for a second copy")
	}
}

func TestCarryBundleWithoutClock(t *testing.T) { // MSH-051
	r := map[string]any{"type": "wwap.node", "version": int64(1), "issued_at": wwap.FormatInstant(carryNow), "expires_at": wwap.FormatInstant(carryNow.Add(time.Hour))}
	for _, years := range []int{-60, -10, 0, 10} {
		b, err := NewBundle(carryID(1), carryID(2), []Put{{Records: []map[string]any{r}}}, false, carryNow.AddDate(years, 0, 0), years == -60, 1)
		if err != nil || b.Lifetime != 3600_000 || b.Created != 0 {
			t.Errorf("clock wrong by %d years: %+v, %v", years, b, err)
		}
	}
}

// carryBlock writes a block with any numbers and a right CRC-32C, or without one.
func carryBlock(kind, number, flags uint64, sum bool, data ...byte) []byte {
	if !sum {
		return append(cborHead(cborHead(cborHead(cborHead([]byte{0x85}, 0, kind), 0, number), 0, flags), 0, crcNone), append([]byte{byte(0x40 + len(data))}, data...)...)
	}
	return withCRC(append(cborHead(cborHead(cborHead(cborHead([]byte{0x86}, 0, kind), 0, number), 0, flags), 0, crc32c), append([]byte{byte(0x40 + len(data))}, data...)...))
}

// TestCarryBlockForms: what a receiver takes beside the order of MSH-051.
func TestCarryBlockForms(t *testing.T) {
	b, err := NewBundle(carryID(1), carryID(2), []Put{{Objects: [][]byte{{1}}}}, false, carryNow, true, 1)
	if err != nil {
		t.Fatal(err)
	}
	raw := b.Encode()
	age, hops := encodeBlock(blockAge, 2, []byte{0}), encodeBlock(blockHops, 3, []byte{0x82, 0x18, 0x20, 0})
	body := encodeBlock(blockPayload, 1, b.Payload)
	primary := raw[1 : len(raw)-1-len(age)-len(hops)-len(body)]
	read := func(parts ...[]byte) error {
		_, _, err := ReadBundle(slices.Concat([]byte{0x9f}, slices.Concat(parts...), []byte{0xff}), carryID(1), carryNow)
		return err
	}
	head := func(flags uint64, report string) []byte {
		p := cborHead(cborHead(cborHead([]byte{0x89}, 0, bundleVersion), 0, flags), 0, crc32c)
		p = appendEndpoint(appendEndpoint(appendEndpoint(p, nodeEndpoint(b.To, "/msg")), b.Source), report)
		p = cborHead(cborHead(append(p, 0x82), 0, b.Created), 0, b.Sequence)
		return withCRC(cborHead(p, 0, b.Lifetime))
	}
	for _, c := range []struct {
		what, want string
		err        error
	}{
		{"the form of the table", "", read(primary, age, hops, body)},
		{"an age with a flag", "", read(primary, carryBlock(blockAge, 2, 1, true, 0), hops, body)},
		{"an age block that says it has 7 parts", wwap.Malformed, read(primary, withCRC(append([]byte{0x87}, age[1:len(age)-5]...)), hops, body)},
		{"the same with 6 parts", "", read(primary, withCRC(append([]byte{0x86}, age[1:len(age)-5]...)), hops, body)},
		{"an age without a checksum", "", read(primary, carryBlock(blockAge, 2, 0, false, 0), hops, body)},
		{"a further block with the number 0", wwap.Malformed, read(primary, carryBlock(200, 0, 0, true, 0), age, hops, body)},
		{"255 hops", "", read(primary, age, carryBlock(blockHops, 3, 0, true, 0x82, 0x18, 0xff, 0), body)},
		{"256 hops", wwap.Malformed, read(primary, age, carryBlock(blockHops, 3, 0, true, 0x82, 0x19, 1, 0, 0), body)},
		{"no hop allowed", wwap.Malformed, read(primary, age, carryBlock(blockHops, 3, 0, true, 0x82, 0, 0), body)},
		{"bytes behind the age", wwap.Malformed, read(primary, carryBlock(blockAge, 2, 0, true, 0, 0), hops, body)},
		{"a payload block with another number", wwap.Malformed, read(primary, age, hops, encodeBlock(blockPayload, 4, b.Payload))},
		{"the primary block written here", "", read(head(0, "dtn:none"), age, hops, body)},
		{"a flag that asks for reports", "", read(head(0x4000, "dtn:none"), age, hops, body)},
		{"a report-to of 1,024 characters", "", read(head(0, "dtn:"+strings.Repeat("x", bundleMaxText)), age, hops, body)},
		{"one character more", wwap.Malformed, read(head(0, "dtn:"+strings.Repeat("x", bundleMaxText+1)), age, hops, body)},
	} {
		carryCode(t, c.what, c.want, c.err)
	}
	_, err = JoinFragments([]*Bundle{{Fragment: true, Total: 3, Payload: []byte{1, 2, 3, 4}}})
	carryCode(t, "a fragment beyond the end", wwap.Malformed, err)
}

func TestCarryEndpoints(t *testing.T) { // RFC 9171: a scheme that we do not know
	for _, part := range []string{"\xf9\x3c\x00", "\xf9\x00\x01", "\xf5", "\x82\x01\x02", "\xa1\x01\x02", "\x1b\x00\x00\x00\x01\x00\x00\x00\x00"} {
		r := &cborReader{b: []byte("\x82\x18\x63" + part)}
		if _, err := r.endpoint(); err != nil || r.i != len(r.b) {
			t.Errorf("%x: %v", part, err)
		}
	}
	for _, part := range []string{"\x18\x17", "\x81\x81\x81\x81\x01", "\x9f\x01\xff", "\x82\x01", "\x5b\xff\xff\xff\xff\xff\xff\xff\xff"} {
		r := &cborReader{b: []byte("\x82\x18\x63" + part)}
		if _, err := r.endpoint(); err == nil {
			t.Errorf("%x was read", part)
		}
	}
}

// ---- parcels ----

func carrySealed(t *testing.T, to string, n int) map[string]any {
	t.Helper()
	r, err := SealedParcel(to, []byte("message "+strconv.Itoa(n)), "urn:example:seal/1?a=1&b=<2>", carryNow, carryNow.Add(20*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func carrySet(issuer, state, root string, count int) *wwap.Record {
	return &wwap.Record{Type: "wwap.held", Version: 1, Obj: map[string]any{"issuer": issuer, "of": map[string]any{"kind": "set", "name": nil},
		"count": strconv.Itoa(count), "root": root, "state": state, "withdrawn": false}}
}

// TestCarryQuarterForNames: one address group cannot close a mailbox with parcels that
// the recipient has taken (MSH-046).
func TestCarryQuarterForNames(t *testing.T) {
	m, to := NewMailbox(20_000), carryID(1)
	m.Serve(to)
	taken := 0
	for ; taken < 400; taken++ {
		r := m.Offer(carrySealed(t, to, taken), "one group", carryNow)
		if r.Status != "kept" {
			break
		}
		m.Delivered(carrySet(to, "delivered", Root([]string{r.Name}), 1), nil)
	}
	if _, same := m.Boxes[boxKey(to)].used("one group"); taken == 400 || same > m.Space/4 {
		t.Errorf("%d parcels of one group take %d bytes", taken, same)
	}
	if r := m.Offer(carrySealed(t, to, 9999), "another group", carryNow); r.Status != "kept" {
		t.Errorf("another group is refused with %s", *r.Code)
	}
}

// TestCarryMadeUpRoot: a record with a root that fits nothing costs little. The first
// code took 3.2 s for 2,000 parcels, and four times as long for twice as many.
func TestCarryMadeUpRoot(t *testing.T) {
	m, to := NewMailbox(1<<30), carryID(1)
	m.Serve(to)
	var names []string
	for i := range 4000 {
		names = append(names, m.Offer(carrySealed(t, to, i), "g", carryNow).Name)
	}
	at := time.Now()
	if gone, _ := m.Delivered(carrySet(to, "delivered", carryID(5), 2000), nil); len(gone) != 0 {
		t.Errorf("%d parcels deleted", len(gone))
	}
	if took := time.Since(at); took > 2*time.Second {
		t.Errorf("%v for one record", took)
	}
	if gone, _ := m.Delivered(carrySet(to, "delivered", Root(names[1:4]), 3), nil); len(gone) != 3 {
		t.Errorf("a short run behind the first: %d deleted", len(gone))
	}
	left := append(names[:1:1], names[4:]...)
	if gone, _ := m.Delivered(carrySet(to, "delivered", Root(left), len(left)), nil); len(gone) != len(left) {
		t.Errorf("everything that waits: %d of %d deleted", len(gone), len(left))
	}
}

// TestCarryWithdrawnSet: a withdrawn record deletes nothing (MSH-007, MSH-046).
func TestCarryWithdrawnSet(t *testing.T) {
	m, to := NewMailbox(1<<20), carryID(1)
	m.Serve(to)
	r := m.Offer(carrySealed(t, to, 1), "g", carryNow)
	held := carrySet(to, "delivered", Root([]string{r.Name}), 1)
	held.Obj["withdrawn"] = true
	if gone, err := m.Delivered(held, nil); len(gone) != 0 || err != nil {
		t.Errorf("%d deleted, %v", len(gone), err)
	}
}

// TestCarryFewTiles: six tiles that name each other can stand for 16,777,216 names.
func TestCarryFewTiles(t *testing.T) { // MSH-004
	store, name := map[string][]byte{}, carryID(1)
	for range 6 {
		d, _ := digestBytes(name)
		tile := bytes.Repeat(d, tileNames)
		name = wwap.RawDigest(tile)
		store[name] = tile
	}
	asked := 0
	tiles := func(n string) ([]byte, bool) { asked++; b, ok := store[n]; return b, ok }
	if got := SetNames(carrySet(carryID(1), "delivered", name, 1<<24), tiles); got != nil || asked != 0 {
		t.Errorf("%d names from %d tiles", len(got), asked)
	}
}

func TestCarryFreshQuestions(t *testing.T) { // MSH-048
	put := map[string]any{"issuer": carryID(1)}
	for _, c := range []struct {
		op     byte
		record map[string]any
		want   string
	}{{frameLookup, put, wwap.NotWanted}, {frameOpenOperations, put, wwap.NotWanted}, {frameFind, put, wwap.NotWanted}, {frameFind, map[string]any{"issuer": nil}, ""}, {frameSubmit, put, ""}} {
		carryCode(t, fmt.Sprintf("operation %d", c.op), c.want, MayCarry(&wwap.Frame{Op: c.op, Body: map[string]any{"record": c.record}}, true, true))
	}
}

// TestCarryRestart: a stored parcel keeps its bytes (MSH-001, MSH-048).
func TestCarryRestart(t *testing.T) {
	m, to := NewMailbox(1<<20), carryID(1)
	m.Serve(to)
	r := m.Offer(carrySealed(t, to, 1), "g", carryNow)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	again := &Mailbox{}
	if err := json.Unmarshal(b, again); err != nil {
		t.Fatal(err)
	}
	w, _, _ := again.Ask(OfKey(KeyOf("to", to)), to, 0, carryNow)
	want, _ := wwap.Canonical(carrySealed(t, to, 1))
	if len(w) != 1 || w[0].Name != r.Name || !bytes.Equal(w[0].Record, want) {
		t.Error("the bytes of a parcel changed")
	}
}

func TestMailboxAllowancesAfterRestart(t *testing.T) {
	a, b := carryID(1), carryID(2)
	m := NewMailbox(1 << 20)
	m.Serve(a)
	m.Serve(b)
	first := carrySealed(t, a, 1)
	if r := m.Offer(first, "g", carryNow); r.Status != "kept" {
		t.Fatal(r)
	}
	m.ServeWithSpace(a, 0)
	saved, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var again Mailbox
	if err := json.Unmarshal(saved, &again); err != nil {
		t.Fatal(err)
	}
	again.Serve(a)
	if r := again.Offer(first, "g", carryNow); r.Status != "known" {
		t.Fatalf("lost existing parcel: %+v", r)
	}
	if r := again.Offer(carrySealed(t, a, 2), "h", carryNow); r.Code == nil || *r.Code != wwap.Busy {
		t.Fatalf("explicit zero allowance: %+v", r)
	}
	if r := again.Offer(carrySealed(t, b, 2), "g", carryNow); r.Status != "kept" {
		t.Fatalf("default allowance: %+v", r)
	}
	if waiting, _, _ := again.Ask(OfKey(KeyOf("to", a)), a, 0, carryNow); len(waiting) != 1 {
		t.Fatal("lowering an allowance removed a waiting parcel")
	}
}

func TestCarryNesting(t *testing.T) { // WIR-001, WIR-047
	for levels, want := range map[int]string{64: "", 65: wwap.Malformed} {
		p := carrySealed(t, carryID(1), 1)
		var v any = "x"
		for range levels - 2 { // the record and extensions are two levels
			v = []any{v}
		}
		p["extensions"] = map[string]any{"urn:example:x": v}
		_, err := OpenParcel(p, carryNow)
		carryCode(t, strconv.Itoa(levels)+" levels", want, err)
	}
}

// TestCarryWrongClock: a question while the clock is wrong destroys nothing (MSH-031).
func TestCarryWrongClock(t *testing.T) {
	m, to, wrong := NewMailbox(1<<20), carryID(1), carryNow.AddDate(10, 0, 0)
	m.Serve(to)
	m.Offer(carrySealed(t, to, 1), "g", carryNow)
	key := OfKey(KeyOf("to", to))
	if w, _, _ := m.Ask(key, to, 0, wrong); len(w) != 0 {
		t.Error("an expired parcel was handed out")
	}
	m.Offer(carrySealed(t, to, 2), "g", wrong)
	if w, _, _ := m.Ask(key, to, 0, carryNow); len(w) != 1 {
		t.Error("the parcel is gone")
	}
	m.Expire(wrong)
	if w, _, _ := m.Ask(key, to, 0, carryNow); len(w) != 0 {
		t.Error("Expire deletes nothing")
	}
}

// TestCarryInside: what came as a file or under a seal is checked like a frame in the
// parcel. The first code had no function for it.
func TestCarryInside(t *testing.T) { // MSH-005, MSH-045
	end := carryNow.Add(time.Hour)
	frame := func(expires time.Time) []byte {
		return carryFrame(t, frameQuote, map[string]any{"input": strings.Repeat("A", 200_000), "record": map[string]any{"expires_at": wwap.FormatInstant(expires)}})
	}
	open := func(content []byte, method string) *Parcel {
		r, err := FileParcel(carryID(1), content, method, true, carryNow, end)
		if err != nil {
			t.Fatal(err)
		}
		p, err := OpenParcel(r, carryNow)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	good, short, junk := frame(end), frame(end.Add(-time.Second)), bytes.Repeat([]byte{1}, 200_000)
	p := open(good, "")
	carryCode(t, "another file", wwap.BindingMismatch, p.OpenFile(short))
	carryCode(t, "the file", "", p.OpenFile(good))
	if p.Frame == nil {
		t.Error("the frame is not there")
	}
	p = open(junk, "urn:example:seal/1")
	carryCode(t, "a sealed file", "", p.OpenFile(junk))
	carryCode(t, "no frame under the seal", wwap.Malformed, p.Inside(junk))
	carryCode(t, "only the sender checks a record that ends earlier", "", p.Inside(short))
	carryCode(t, "the frame under the seal", "", p.Inside(good))
	_, err := FileParcel(carryID(1), make([]byte, parcelMaxFrame), "urn:example:seal/1", true, carryNow, end)
	carryCode(t, "a content that fits into the parcel", wwap.Malformed, err)
}

// TestCarryOutbox is new: a sender keeps its own copy (MSH-048).
func TestCarryOutbox(t *testing.T) {
	o, to := &Outbox{}, carryID(1)
	var names []string
	for i := range 3 {
		s, err := o.Keep(carrySealed(t, to, i), carryNow)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, s.Name)
	}
	o.Keep(carrySealed(t, to, 0), carryNow)
	took := func(what string, by, state string, list []string, done, left int) {
		t.Helper()
		if got, err := o.Took(carrySet(by, state, Root(list), len(list)), list); err != nil || len(got) != done || len(o.Sent) != left {
			t.Errorf("%s: %d done, %d left, %v", what, len(got), len(o.Sent), err)
		}
	}
	for i := range 20 {
		took("a carrier", carryID(100+i), "held", names, 0, 3)
	}
	took("a carrier that says delivered", carryID(9), "delivered", names, 0, 3)
	took("the recipient says held", to, "held", names, 0, 3)
	if n := len(o.Sent[0].Carriers); n != outboxCarriers {
		t.Errorf("%d carriers remembered", n)
	}
	_, err := o.Took(carrySet(to, "delivered", Root(names), 3), names[:2])
	carryCode(t, "another list", wwap.BindingMismatch, err)
	took("the recipient", to, "delivered", names[:2], 2, 1)
	o.Expire(carryNow.Add(20*24*time.Hour - time.Second))
	if len(o.Sent) != 1 {
		t.Error("a copy went before its end")
	}
	o.Expire(carryNow.Add(20 * 24 * time.Hour))
	if len(o.Sent) != 0 {
		t.Error("a copy is left after its end")
	}
}

// ---- feeds ----

// TestCarryFork: an issuer that shows two lists cannot go on with one of them (MSH-013).
func TestCarryFork(t *testing.T) {
	names := carryNames(20)
	other := slices.Clone(names)
	other[0] = carryID(7)
	start := func() *Feed {
		f := NewFeed(carryID(1), "a")
		carryCode(t, "the first head", "", f.Offer(carryHead(t, "a", 5, names[:3]), nil, carryNow))
		return f
	}
	f := start()
	carryCode(t, "the same length and another root", wwap.NotCurrent, f.Offer(carryHead(t, "a", 5, other[:3]), nil, carryNow))
	f.Offer(carryHead(t, "a", 6, names), [][]byte{Path(names, 2), Path(names, 2)}, carryNow)
	if f.State(carryNow) != FeedFault || len(f.Fault) != 2 {
		t.Errorf("the reader goes on: %q", f.State(carryNow))
	}
	// A shorter second list needs no path yet. The next head cannot continue both.
	f = start()
	f.Offer(carryHead(t, "a", 5, other[:2]), nil, carryNow)
	if from, to := f.Need(); f.State(carryNow) != FeedTwins || from != to {
		t.Errorf("one of two heads is used: %q, %d to %d", f.State(carryNow), from, to)
	}
	if err := f.Offer(carryHead(t, "a", 6, names), [][]byte{Path(names, 2), Path(names, 1)}, carryNow); err != nil || f.State(carryNow) != FeedFault {
		t.Errorf("the next head continues one of two: %v, %q", err, f.State(carryNow))
	}
	// A longer second list with its path.
	f = start()
	f.Offer(carryHead(t, "a", 5, other[:9]), [][]byte{Path(other[:9], 2)}, carryNow)
	if f.State(carryNow) != FeedFault {
		t.Errorf("a longer list that does not continue: %q", f.State(carryNow))
	}
}

// TestCarryBehindAGap: a notice behind a missing one can be obeyed (MSH-013).
func TestCarryBehindAGap(t *testing.T) {
	names := carryNames(20)
	f := NewFeed(carryID(1), "a")
	f.Offer(carryHead(t, "a", 5, names), nil, carryNow)
	f.Unfetched(0)
	carryCode(t, "position 7", "", f.Belongs(names[7], 7, Path(names, 7)))
	carryCode(t, "another notice", wwap.BindingMismatch, f.Belongs(names[8], 7, Path(names, 7)))
	carryCode(t, "a head of an earlier second", wwap.NotCurrent, f.Offer(carryHead(t, "a", 4, names), nil, carryNow))
	carryCode(t, "behind the end", wwap.BindingMismatch, f.Belongs(names[7], 20, Path(names, 7)))
	carryCode(t, "out of order", wwap.BindingMismatch, f.Apply(names[7], 7, Path(names, 7)))
	if empty := NewFeed(carryID(1), "a"); true {
		empty.Head = &FeedHead{Withdrawn: true, Root: Root(nil), Expires: carryNow.Add(time.Hour)}
		if empty.State(carryNow) != FeedWithdrawn {
			t.Errorf("a withdrawn feed: %q", empty.State(carryNow))
		}
	}
	if f.Applied != 0 || f.State(carryNow) != FeedMissing {
		t.Errorf("%d applied, %q", f.Applied, f.State(carryNow))
	}
}

// ---- books ----

func TestCarryTermsHaveALimit(t *testing.T) { // MSH-039, MSH-044
	me := carryID(1)
	s := &Shelf{Book: "book"}
	carryCode(t, "the first term", "", s.Admit(&BookPaper{Type: "wwap.book", Name: "book", Signer: me, Members: []string{me}, Quorum: 1}, nil))
	next := func(i int) error {
		p := &BookPaper{Type: "wwap.book", Name: strconv.Itoa(i), Book: "book", Previous: "book", Term: 1, Signer: me, Members: []string{me}, Quorum: 1}
		return s.Admit(p, []*BookPaper{{Type: "wwap.book-consent", Of: p.Name, Signer: me}})
	}
	for i := range shelfMost - 1 {
		if err := next(i); err != nil {
			t.Fatal(i, err)
		}
	}
	carryCode(t, "one more", wwap.Busy, next(shelfMost))
	carryCode(t, "one that is listed", "", next(0))
	if len(s.Terms) != shelfMost {
		t.Errorf("%d records", len(s.Terms))
	}
}

func TestCarryBookForms(t *testing.T) {
	records := carryFile(t, "books")["records"].(map[string]any)
	change := func(name, member string, v any) error {
		r := maps.Clone(records[name].(map[string]any))
		r[member] = v
		_, err := PaperOf(r)
		return err
	}
	members := records["book"].(map[string]any)["members"].([]any)
	n := int64(len(members))
	for _, c := range []struct {
		member string
		v      any
		want   string
	}{{"quorum", int64(0), wwap.Malformed}, {"quorum", nil, wwap.Malformed}, {"quorum", n + 1, wwap.Malformed}, {"quorum", n, ""},
		{"members", []any{members[0], members[0], members[0]}, wwap.Malformed}, {"term", "007", wwap.Malformed}, {"term", "7", ""}} {
		carryCode(t, fmt.Sprintf("%s %.20v", c.member, c.v), c.want, change("book", c.member, c.v))
	}
	point := func(size, root string) error {
		_, err := CheckpointOf(map[string]any{"type": "wwap.checkpoint", "version": int64(1), "term": "0", "epoch": "0", "size": size, "root": root, "issued_at": wwap.FormatInstant(carryNow)}, "g")
		return err
	}
	carryCode(t, "an empty history", "", point("0", Root(nil)))
	carryCode(t, "an empty history with a root", wwap.BindingMismatch, point("0", carryID(1)))
	carryCode(t, "a root that is no digest", wwap.Malformed, point("1", "x"))
}

// TestCarryTiles is new: the tiles that travel with a report, and what a reader takes.
func TestCarryTiles(t *testing.T) { // MSH-044, MSH-065
	names, store := carryNames(300), map[string][]byte{}
	point := func(size int) *Checkpoint {
		return &Checkpoint{Name: strconv.Itoa(size), Size: uint64(size), Root: Root(names[:size]), IssuedAt: carryNow}
	}
	tiles := func(name string) ([]byte, bool) { b, ok := store[name]; return b, ok }
	short, long := point(40), point(300)
	path := Path(names, 39)
	for b := path; len(b) > 0; b = b[min(tileNames*nameBytes, len(b)):] {
		tile := b[:min(tileNames*nameBytes, len(b))]
		store[wwap.RawDigest(tile)] = tile
	}
	if got := ComparisonTiles(short, long, tiles); len(got) != 3 || len(slices.Concat(got...)) != len(path) {
		t.Errorf("%d tiles", len(got))
	}
	sent := map[string][]byte{}
	for _, b := range ComparisonTiles(long, short, tiles) {
		sent[wwap.RawDigest(b)] = b
	}
	if rel, _ := Compare(short, long, func(name string) ([]byte, bool) { b, ok := sent[name]; return b, ok }); rel != HistoryContinued {
		t.Errorf("a holder with these tiles finds relation %d", rel)
	}
	delete(store, wwap.RawDigest(path[:tileNames*nameBytes]))
	if got := ComparisonTiles(short, long, tiles); len(got) != 2 {
		t.Errorf("%d tiles, one is missing", len(got))
	}
	next := point(40)
	next.Term = 1
	long.Epoch = 9
	if Newest(nil) != nil || Newest([]*Checkpoint{short, next, long}) != next || Newest([]*Checkpoint{long, short}) != long {
		t.Error("the highest term comes first")
	}
}

// TestCarryPlaces: one unconnected checkpoint from each address group, counted by who
// brought it, also after one took the place of another (MSH-065).
func TestCarryPlaces(t *testing.T) {
	names, store := carryNames(300), map[string][]byte{}
	tiles := func(name string) ([]byte, bool) { b, ok := store[name]; return b, ok }
	h := &Heads{}
	offer := func(size int, group, want string) {
		t.Helper()
		_, _, err := h.Offer(&Checkpoint{Name: strconv.Itoa(size), Size: uint64(size), Root: Root(names[:size]), IssuedAt: carryNow, Group: group}, tiles)
		carryCode(t, fmt.Sprintf("%d from %s", size, group), want, err)
	}
	offer(17, "g0", "")
	offer(40, "g1", "")
	path := Path(names[:100], 39)
	for _, tile := range [][]byte{path[:1024], path[1024:]} {
		store[wwap.RawDigest(tile)] = tile
	}
	offer(100, "g2", "") // continues 40
	if len(h.Loose) != 1 || h.Loose[0].Name != "100" {
		t.Fatalf("%d unconnected", len(h.Loose))
	}
	offer(120, "g2", wwap.Busy)
	offer(130, "g1", "")
}

// TestCarryFalseTiles: a tile that is not what its name or the count says.
func TestCarryFalseTiles(t *testing.T) { // MSH-004, MSH-065
	names := carryNames(5)
	long, _ := digests(names) // 5 names, and a list of 40 has 3 tiles
	for _, c := range []struct {
		root, missing string
	}{{wwap.RawDigest(long), ""}, {carryID(1), carryID(1)}} {
		path, missing, ok := PathFromTiles(16, 40, c.root, func(string) ([]byte, bool) { return long, true })
		if path != nil || missing != c.missing || ok {
			t.Errorf("%d bytes, missing %.30q, %v", len(path), missing, ok)
		}
	}
}

func TestCarryBookSigners(t *testing.T) { // MSH-044
	a, b, w := carryID(1), carryID(2), carryID(3)
	first := &BookPaper{Type: "wwap.book", Name: "book", Signer: a, Writers: []string{a, w}, Members: []string{a, b}, Quorum: 1}
	second := func(signer string) *BookPaper {
		return &BookPaper{Type: "wwap.book", Name: "second", Book: "book", Previous: "book", Term: 1, Signer: signer, Writers: []string{a}, Members: []string{a}, Quorum: 1}
	}
	s := &Shelf{Book: "book"}
	carryCode(t, "the first term", "", s.Admit(first, nil))
	consent := []*BookPaper{{Type: "wwap.book-consent", Of: "second", Signer: a}}
	carryCode(t, "a next term that a stranger signed", wwap.NotAuthorized, s.Admit(second(carryID(9)), consent))
	carryCode(t, "a next term that a writer signed who leaves", "", s.Admit(second(w), consent))
	carryCode(t, "the consent of a member who leaves", "", s.Admit(&BookPaper{Type: "wwap.book-consent", Of: "second", Signer: b}, nil))
	carryCode(t, "the consent of a writer who leaves and was no member", wwap.NotAuthorized, s.Admit(&BookPaper{Type: "wwap.book-consent", Of: "second", Signer: w}, nil))
}

// ---- strangers ----

// TestCarryWorstInputs uses full-length inputs of other forms than the first test.
func TestCarryWorstInputs(t *testing.T) {
	frame := func(body string) []byte {
		head := []byte{'W', 'W', 'A', 'P', packFrameVersion, packPutOperation, 0, 0}
		return append(binary.BigEndian.AppendUint32(head, uint32(len(body))), body...)
	}
	inEvidence := func(s string) []byte {
		return frame(`{"evidence":{"delegations":[],"identity_records":[` + s + `],"revocations":[]},"objects":["AA"],"receipt":false,"records":[]}`)
	}
	many := func(size int, f func(i int) string) string {
		var s strings.Builder
		for i := 0; ; i++ {
			if x := f(i); s.Len()+len(x) < size {
				s.WriteString(x)
			} else {
				return strings.TrimSuffix(s.String(), ",")
			}
		}
	}
	const full = packMaxBody - 200
	inputs := map[string][]byte{
		"short names":            inEvidence("{" + many(full, func(i int) string { return fmt.Sprintf(`"%08d":0,`, i) }) + "}"),
		"names of 40":            inEvidence("{" + many(full, func(i int) string { return fmt.Sprintf(`"%s%08d":0,`, strings.Repeat("a", 32), i) }) + "}"),
		"names beyond ASCII":     inEvidence("{" + many(full, func(i int) string { return fmt.Sprintf(`"%s%08d":0,`, strings.Repeat("\u00e4", 48), i) }) + "}"),
		"names of 1,000":         inEvidence("{" + many(full, func(i int) string { return fmt.Sprintf(`"%s%08d":0,`, strings.Repeat("a", 992), i) }) + "}"),
		"names in a wrong order": inEvidence("{" + many(full, func(i int) string { return fmt.Sprintf(`"%08d":0,`, 99999999-i) }) + "}"),
		"one record":             frame(`{"evidence":{"delegations":[],"identity_records":[],"revocations":[]},"objects":[],"receipt":false,"records":[{` + many(1040000, func(i int) string { return fmt.Sprintf(`"%08d":0,`, i) }) + `,"type":"a","version":1}]}`),
		"smallest frames":        bytes.Repeat(frame(`{"evidence":{"delegations":[],"identity_records":[],"revocations":[]},"objects":["AA"],"receipt":false,"records":[]}`), full/129),
	}
	// The canonical form sorts the names of members. The comparison in package wwap copies
	// names beyond ASCII each time, so they get a wider limit.
	u := carryUse{most: 250}
	for _, name := range slices.Sorted(maps.Keys(inputs)) {
		input := inputs[name]
		one := carryUse{most: u.most}
		one.measure(t, name, input, func() error { _, _, _, err := ReadPack(input); return err })
		t.Logf("%d bytes, %s: %v, %.0f bytes for one byte, read %d", len(input), name, one.slowest, one.ratio, one.read)
		u.read += one.read
	}
	if u.read != 6 {
		t.Errorf("%d of 7 were read, and only the one in a wrong order is damaged", u.read)
	}

	// A bundle of further blocks, each with its own number.
	b, _ := NewBundle(carryID(1), carryID(2), []Put{{Objects: [][]byte{{1}}}}, false, carryNow, true, 1)
	raw := b.Encode()
	end := len(raw) - 1 - len(encodeBlock(blockPayload, 1, b.Payload))
	var blocks []byte
	for i := uint64(4); len(blocks) < full; i++ {
		blocks = append(cborHead(append(blocks, 0x85, 0x18, 0xc8), cborUint, i), 0, 0, 0x40)
	}
	input := slices.Concat(raw[:end], blocks, raw[end:])
	one := carryUse{}
	one.measure(t, "further blocks", input, func() error { _, _, err := ReadBundle(input, carryID(1), carryNow); return err })
	t.Logf("%d bytes of further blocks: %v, %.0f bytes for one byte, read %d", len(input), one.slowest, one.ratio, one.read)
	if one.read != 1 {
		t.Error("further blocks are accepted (MSH-051)")
	}
}

// carryValue is a random JSON value, often one that a careless reader does not expect.
func carryValue(rnd *rand.Rand) any {
	return []any{nil, true, int64(0), int64(-1), int64(wwap.MaxSafe), "", "0", "007", "-1", strconv.FormatUint(rnd.Uint64(), 10), strings.Repeat("9", 38), "x",
		carryID(rnd.IntN(4)), "shake256-512:", []any{}, []any{nil, int64(1)}, []any{"a", "a"}, map[string]any{}, map[string]any{"kind": "set", "name": nil}, map[string]any{"kind": int64(1)}}[rnd.IntN(20)]
}

// TestCarryChangedRecords: records of strangers with changed members reach the parcel,
// checkpoint and book readers without a schema before them. Nothing may panic.
func TestCarryChangedRecords(t *testing.T) {
	var records []map[string]any
	for _, group := range []string{"parcels", "heads", "books"} {
		all := carryFile(t, group)["records"].(map[string]any)
		for _, name := range slices.Sorted(maps.Keys(all)) {
			records = append(records, all[name].(map[string]any))
		}
	}
	rnd, m, h := rand.New(rand.NewPCG(20261223, 2)), NewMailbox(1<<16), &Heads{}
	book, _ := PaperOf(carryFile(t, "books")["records"].(map[string]any)["book"].(map[string]any))
	s := &Shelf{Book: book.Name, Terms: map[string]*BookPaper{book.Name: book}}
	none := func(string) ([]byte, bool) { return nil, false }
	points, papers := 0, 0
	for range 10_000 {
		r := maps.Clone(records[rnd.IntN(len(records))])
		names := slices.Sorted(maps.Keys(r))
		for range 1 + rnd.IntN(2) {
			if name := names[rnd.IntN(len(names))]; rnd.IntN(8) == 0 {
				delete(r, name)
			} else {
				r[name] = carryValue(rnd)
			}
		}
		if to, ok := r["to"].(string); ok && rnd.IntN(2) == 0 {
			m.Serve(to)
		}
		m.Offer(r, "g", carryNow)
		m.Delivered(&wwap.Record{Obj: r}, nil)
		if c, err := CheckpointOf(r, strconv.Itoa(rnd.IntN(30))); err == nil {
			points++
			h.Offer(c, none)
			h.Recheck(none)
		}
		if p, err := PaperOf(r); err == nil {
			papers++
			s.Admit(p, []*BookPaper{p})
			s.Covered(p, []*BookPaper{p})
		}
	}
	if points < 500 || papers < 500 || len(h.Loose) > headMaxLoose+1 {
		t.Errorf("%d checkpoints and %d papers read, %d unconnected", points, papers, len(h.Loose))
	}
}
