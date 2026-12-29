package mesh

import (
	"bytes"
	"encoding/base64"
	"slices"
	"strconv"
	"time"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Limits of MSH-045.
const (
	parcelMaxFrame = 190000
	parcelMaxLife  = 30 * 24 * time.Hour
	parcelMaxAhead = parcelMaxLife + wwap.Skew // 2,592,300 seconds
)

// Frame operations whose bodies hold private records or need a fresh nonce.
const (
	frameQuote          = 33
	frameLookup         = 35
	frameOpenOperations = 37
	frameSubmit         = 38
	frameFind           = 39
	frameBookRead       = 42
)

// Parcel is a wwap.parcel record that passed the checks of a receiver.
type Parcel struct {
	Name    string // names the record, and tells a second copy, MSH-048
	To      string
	Expires time.Time
	Seal    string      // sealing method, "" when every carrier can read the content
	Content []byte      // the frame or the sealed message, nil when it is a file
	Frame   *wwap.Frame // the readable frame, nil when it is sealed or a file
	File    *File       // of a larger content that travels beside the parcel, MSH-005
	Size    int         // canonical bytes
}

// IsError tells that the frame is an error. It changes no state, MSH-045.
func (p *Parcel) IsError() bool {
	if p.Frame == nil || !p.Frame.Response {
		return false
	}
	_, ok := p.Frame.Body["code"]
	return ok
}

// OpenParcel checks a parcel as a receiver does, the final one or a mailbox. The
// frame inside counts as if it came from the network, whoever brought it.
func OpenParcel(record map[string]any, now time.Time) (*Parcel, error) { // MSH-045
	c, err := wwap.Canonical(record)
	if err != nil {
		return nil, err
	}
	r, err := wwap.ParseRecord(c, "wwap.parcel") // also its own size and nesting, WIR-047
	if err != nil {
		return nil, err
	}
	p := &Parcel{Name: r.Digest(), To: r.Str("to"), Expires: r.Time("expires_at"), Seal: r.Str("seal"), Size: len(c)}
	if (r.Obj["frame"] == nil) == (r.Obj["file"] == nil) {
		return nil, carryErr(wwap.BindingMismatch, "exactly one of frame and file is null")
	}
	if !now.Before(p.Expires) || p.Expires.After(now.Add(parcelMaxAhead)) {
		return nil, carryErr(wwap.NotCurrent, "expires_at has passed or is too far ahead")
	}
	if file := r.Map("file"); file != nil {
		p.File, err = parcelFile(file)
		return p, err
	}
	if p.Content, err = wwap.B64Decode(r.Str("frame")); err != nil {
		return nil, err
	}
	if len(p.Content) > parcelMaxFrame {
		return nil, carryErr(wwap.Malformed, "a frame of %d bytes", len(p.Content))
	}
	if p.Seal != "" {
		return p, nil // only the recipient can look inside
	}
	return p, p.Inside(p.Content)
}

// OpenFile takes the content that travelled as a file beside the parcel.
func (p *Parcel) OpenFile(content []byte) error { // MSH-005, MSH-045
	if p.File == nil {
		return carryErr(wwap.BindingMismatch, "this parcel names no file")
	}
	if err := p.File.CheckWhole(content); err != nil {
		return err
	}
	p.Content = content
	if p.Seal != "" {
		return nil
	}
	return p.Inside(content)
}

// Inside checks the frame of the parcel as if it came from the network. The
// recipient of a sealed parcel calls it with the frame that was under the seal.
func (p *Parcel) Inside(frame []byte) error { // MSH-045
	f, err := wwap.DecodeFrame(frame)
	if err != nil {
		return err
	}
	p.Frame = f
	return nil
}

// frameExpiry is the earliest expires_at of the records that a frame carries.
func frameExpiry(f *wwap.Frame) (first time.Time, ok bool) {
	var records []any
	records = append(records, f.Body["record"])
	if a, is := f.Body["records"].([]any); is {
		records = append(records, a...)
	}
	for _, x := range records {
		m, _ := x.(map[string]any)
		s, _ := m["expires_at"].(string)
		if t, err := wwap.ParseInstant(s); err == nil && (!ok || t.Before(first)) {
			first, ok = t, true
		}
	}
	return first, ok
}

// parcelFile checks that count and size agree, as in MSH-012.
func parcelFile(m map[string]any) (*File, error) {
	f := &File{}
	f.Name, _ = m["name"].(string)
	f.Root, _ = m["root"].(string)
	var err error
	if f.Count, err = counterOf(m["count"]); err != nil {
		return nil, err
	}
	if f.Size, err = counterOf(m["size"]); err != nil {
		return nil, err
	}
	if f.Count != filePieces(f.Size) {
		return nil, carryErr(wwap.BindingMismatch, "%d pieces for %d bytes", f.Count, f.Size)
	}
	return f, nil
}

// filePieces is the number of pieces of a file, MSH-005.
func filePieces(size uint64) uint64 {
	n := size / packMaxObject
	if size%packMaxObject != 0 {
		n++
	}
	return n
}

// counterOf reads a counter of WIR-006. No list or file that exists needs more
// than 64 bits, so a larger number is refused.
func counterOf(v any) (uint64, error) {
	s, _ := v.(string)
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != s { // no leading zeros
		return 0, carryErr(wwap.Malformed, "%q is no counter that this program can use", s)
	}
	return n, nil
}

// MayCarry tells whether a sender may give this frame to a carrier. agreed says
// that both sides accept that the carrier can read it.
func MayCarry(f *wwap.Frame, sealed, agreed bool) error { // MSH-047, MSH-048
	if !f.Response {
		r, _ := f.Body["record"].(map[string]any)
		fresh := f.Op == frameLookup || f.Op == frameOpenOperations || (f.Op == frameFind || f.Op == frameBookRead) && r["issuer"] != nil
		if fresh {
			return carryErr(wwap.NotWanted, "a question with a fresh nonce does not travel in a parcel")
		}
	}
	private := f.Op >= frameQuote && f.Op <= frameSubmit || f.Op == frameBookRead
	records, _ := f.Body["records"].([]any) // of a put
	for _, x := range records {
		r, _ := x.(map[string]any)
		_, hidden := privateType(r)
		private = private || hidden
	}
	if private && !sealed && !agreed {
		return carryErr(wwap.NotWanted, "a private record needs a seal or the consent of both sides")
	}
	return nil
}

// NewParcel makes a parcel around one frame that every carrier can read. A sealed
// message goes through SealedParcel.
func NewParcel(to string, frame []byte, agreed bool, now, expires time.Time) (map[string]any, error) { // MSH-045
	expires, err := openContent(frame, agreed, expires)
	if err != nil {
		return nil, err
	}
	return makeParcel(to, frame, nil, nil, now, expires)
}

// openContent checks a frame that every carrier can read, and gives the instant
// after which a parcel with it has no use.
func openContent(frame []byte, agreed bool, expires time.Time) (time.Time, error) {
	f, err := wwap.DecodeFrame(frame)
	if err != nil {
		return expires, err
	}
	if t, ok := frameExpiry(f); ok && t.Before(expires) {
		expires = t
	}
	return expires, MayCarry(f, false, agreed)
}

// SealedParcel makes a parcel around a sealed message. method is the name of the
// sealing method, and the seal has bound to and expires already. Nobody can look
// inside any more, so the caller asks MayCarry before it seals.
func SealedParcel(to string, sealed []byte, method string, now, expires time.Time) (map[string]any, error) {
	return makeParcel(to, sealed, nil, method, now, expires)
}

// FileParcel announces a content above 190,000 bytes that travels as a file. method
// is "" for a frame that every carrier can read.
func FileParcel(to string, content []byte, method string, agreed bool, now, expires time.Time) (map[string]any, error) { // MSH-005
	if len(content) <= parcelMaxFrame {
		return nil, carryErr(wwap.Malformed, "%d bytes stand in the parcel itself", len(content))
	}
	seal := any(method)
	if method == "" {
		var err error
		if expires, err = openContent(content, agreed, expires); err != nil {
			return nil, err
		}
		seal = nil
	}
	f, _ := FileOf(content)
	file := map[string]any{"name": f.Name, "root": f.Root, "count": strconv.FormatUint(f.Count, 10), "size": strconv.FormatUint(f.Size, 10)}
	return makeParcel(to, nil, file, seal, now, expires)
}

func makeParcel(to string, content []byte, file map[string]any, seal any, now, expires time.Time) (map[string]any, error) {
	if len(content) > parcelMaxFrame {
		return nil, carryErr(wwap.TooLarge, "%d bytes need a file beside the parcel", len(content))
	}
	if last := now.Add(parcelMaxLife); expires.After(last) {
		expires = last
	}
	r := map[string]any{"type": "wwap.parcel", "version": int64(1), "to": to, "expires_at": wwap.FormatInstant(expires),
		"frame": nil, "file": nil, "seal": seal}
	if file != nil {
		r["file"] = file
	} else {
		r["frame"] = base64.RawURLEncoding.EncodeToString(content)
	}
	_, err := OpenParcel(r, now)
	return r, err
}

// Mailbox keeps parcels for the identities that its operator agreed to serve.
type Mailbox struct { // MSH-046
	Space int             // default bytes for each recipient
	Boxes map[string]*Box // by the region of the `to` key of the recipient
}

// Box holds what waits for one recipient.
type Box struct {
	ID      string
	Space   *int                                `json:",omitempty"` // nil uses the mailbox default, including on older stores
	Waiting []*Waiting                          // in the order of arrival
	Gone    map[string]Gone                     // delivered ones by name, until they expire
	Objects map[string]map[string]*ParcelObject // parcel: raw-bytes name
	Next    uint64                              // position of the next parcel
}

// ParcelObject is a tile or piece whose raw-bytes name is its inner map key.
type ParcelObject struct {
	Data    []byte
	Group   string
	Expires time.Time
	Level   uint64 // zero for a piece, one for a tile over pieces
	Index   uint64 // position among the tiles or pieces of this level
}

// Gone is what stays of a delivered parcel, so that a repeated one is still known.
type Gone struct {
	Group   string
	Expires time.Time
}

// Waiting is one parcel in a mailbox.
type Waiting struct {
	Name     string
	Position uint64
	Group    string // address group that brought it
	Size     int
	Expires  time.Time
	Record   []byte // C(record), unchanged also after a restart
	File     *File  // content that travels beside the parcel, nil for an inline frame
}

// goneCost is what the name of a delivered parcel takes of the space, also of the
// quarter of its address group. Otherwise one group could fill the space with names.
const goneCost = 200

func boxKey(id string) string { return OfKey(KeyOf("to", id)).String() }

// NewMailbox makes an empty mailbox. JSON of the whole struct is its durable form.
func NewMailbox(space int) *Mailbox { return &Mailbox{Space: space, Boxes: map[string]*Box{}} }

// Serve adds an identity. Refuse ends the service and drops what waits.
func (m *Mailbox) Serve(id string) {
	if m.Boxes[boxKey(id)] == nil {
		m.Boxes[boxKey(id)] = &Box{ID: id, Gone: map[string]Gone{}}
	}
}

// ServeWithSpace sets this recipient's byte allowance. A reduction never evicts mail.
func (m *Mailbox) ServeWithSpace(id string, space int) {
	m.Serve(id)
	m.Boxes[boxKey(id)].Space = &space
}

func (m *Mailbox) Refuse(id string) { delete(m.Boxes, boxKey(id)) }

// Offer takes a parcel that came from an address group. What has expired takes space
// until Expire, because only the caller knows whether the clock can be trusted.
func (m *Mailbox) Offer(record map[string]any, group string, now time.Time) Result { // MSH-046
	name, _ := wwap.RecordDigest(record)
	p, err := OpenParcel(record, now)
	if err != nil {
		return refused(name, wwap.CodeOf(err))
	}
	box := m.Boxes[boxKey(p.To)]
	if box == nil {
		return refused(name, wwap.NotWanted)
	}
	if box.has(name) { // once before it expires, also after its delivery
		return known(name)
	}
	if !m.fits(box, group, p.Size) {
		return refused(name, wwap.Busy)
	}
	c, err := wwap.Canonical(record)
	if err != nil {
		return refused(name, wwap.CodeOf(err))
	}
	box.Waiting = append(box.Waiting, &Waiting{Name: name, Position: box.Next, Group: group, Size: p.Size, Expires: p.Expires, Record: c, File: p.File})
	box.Next++
	return kept(name)
}

// Parcels and their file bytes share the same recipient and address group limits.
func (m *Mailbox) fits(box *Box, group string, size int) bool {
	space := m.Space
	if box.Space != nil {
		space = *box.Space
	}
	all, same := box.used(group)
	return size <= space/4-same && size <= space-all
}

// used is the space that all parcels take, and those of one address group.
func (b *Box) used(group string) (all, same int) { // MSH-046
	count := func(size int, from string) {
		all += size
		if from == group {
			same += size
		}
	}
	for _, w := range b.Waiting {
		count(w.Size, w.Group)
	}
	for _, g := range b.Gone {
		count(goneCost, g.Group)
	}
	for _, objects := range b.Objects {
		for _, o := range objects {
			count(len(o.Data), o.Group)
		}
	}
	return all, same
}

func refused(name, code string) Result { return Result{Name: name, Status: "refused", Code: &code} }

func (b *Box) has(name string) bool {
	_, gone := b.Gone[name]
	return gone || slices.ContainsFunc(b.Waiting, func(w *Waiting) bool { return w.Name == name })
}

// OfferObject takes a tile or piece after its parcel. The parcel's source group pays
// for it, and Space bounds both the map and the bytes (MSH-046).
func (m *Mailbox) OfferObject(data []byte, now time.Time) Result {
	name := wwap.RawDigest(data)
	knownAlready := false
	for _, box := range m.Boxes {
		for _, w := range box.Waiting {
			if w.File == nil || !now.Before(w.Expires) {
				continue
			}
			objects := box.Objects[w.Name]
			if objects[name] != nil {
				knownAlready = true
				continue // another waiting parcel may need its own copy
			}
			level, index, ok := w.accepts(data, name, objects)
			if !ok {
				continue
			}
			if !m.fits(box, w.Group, len(data)) {
				return refused(name, wwap.Busy)
			}
			if box.Objects == nil {
				box.Objects = map[string]map[string]*ParcelObject{}
			}
			if box.Objects[w.Name] == nil {
				box.Objects[w.Name] = map[string]*ParcelObject{}
			}
			box.Objects[w.Name][name] = &ParcelObject{Data: bytes.Clone(data), Group: w.Group, Expires: w.Expires, Level: level, Index: index}
			return kept(name)
		}
	}
	if knownAlready {
		return known(name)
	}
	return refused(name, wwap.NotWanted)
}

// accepts checks an object against the file tree. The level and index come from the
// signed piece count, never from the length of an object (MSH-004, MSH-005).
func (w *Waiting) accepts(data []byte, name string, objects map[string]*ParcelObject) (level, index uint64, ok bool) {
	count := w.File.Count
	level = 1
	for count > tileNames {
		count = tilesFor(count)
		level++
	}
	if len(data) == int(count)*nameBytes && wwap.RawDigest(data) == w.File.Root {
		return level, 0, true
	}
	digest, err := digestBytes(name)
	if err != nil {
		return 0, 0, false
	}
	for _, parent := range objects {
		if parent.Level == 0 {
			continue // a leaf piece is not a tile
		}
		for place := 0; place < len(parent.Data); place += nameBytes {
			if !bytes.Equal(parent.Data[place:place+nameBytes], digest) {
				continue
			}
			index = parent.Index*tileNames + uint64(place/nameBytes)
			count = w.File.Count
			for n := uint64(1); n < parent.Level; n++ {
				count = tilesFor(count)
			}
			if index >= count {
				continue
			}
			if parent.Level == 1 {
				// A piece is either full length or the one shorter last piece (MSH-005).
				if uint64(len(data)) == w.File.PieceSize(index) {
					return 0, index, true
				}
				continue
			}
			names := w.File.Count // that the tiles of this level hold together
			for n := uint64(2); n < parent.Level; n++ {
				names = tilesFor(names)
			}
			size := min(tileNames, names-index*tileNames) * nameBytes
			if uint64(len(data)) == size {
				return parent.Level - 1, index, true
			}
		}
	}
	return 0, 0, false
}

// GetObject returns a tile or piece by its raw-bytes name. Parcel records are
// deliberately absent (MSH-046).
func (m *Mailbox) GetObject(name string, now time.Time) ([]byte, bool) {
	for _, box := range m.Boxes {
		for _, objects := range box.Objects {
			if object := objects[name]; object != nil && now.Before(object.Expires) {
				return bytes.Clone(object.Data), true
			}
		}
	}
	return nil, false
}

func (b *Box) deleteObjects(parcel string) {
	delete(b.Objects, parcel)
}

// Ask answers a question about a region with the parcels from a position on.
// asker is the identity that signed the question, "" for an anonymous one. mine
// tells that the region is the `to` key of a recipient. For every other region
// the caller goes on as if this mailbox had no parcel.
func (m *Mailbox) Ask(region Region, asker string, from uint64, now time.Time) (parcels []*Waiting, mine bool, err error) { // MSH-046
	page, mine, err := m.read(region, asker, from, 0, 0, now)
	return page.Items, mine, err
}

// ParcelPage separates the listed items from the prefix enclosed in the answer.
// Next is the local position after the last listed item, even if With is zero.
type ParcelPage struct {
	Items []*Waiting
	With  int
	Next  uint64
	More  bool
}

// Page applies the limit and byte budget of a question for parcels (MSH-018,
// MSH-019, MSH-022, MSH-046). The caller checks the signature and the cursor.
// As with Ask, mine is false for any region other than the exact destination.
func (m *Mailbox) Page(region Region, asker string, from uint64, limit, room int, now time.Time) (ParcelPage, bool, error) {
	if limit < 1 || limit > 256 || room < 0 || room > 1<<20 {
		return ParcelPage{}, false, carryErr(wwap.Malformed, "invalid question limit or byte budget")
	}
	return m.read(region, asker, from, limit, room, now)
}

func (m *Mailbox) read(region Region, asker string, from uint64, limit, room int, now time.Time) (page ParcelPage, mine bool, err error) {
	box := m.Boxes[region.String()]
	if box == nil {
		return page, false, nil
	}
	if asker != box.ID {
		return page, true, carryErr(wwap.NotAuthorized, "only the recipient may ask for its parcels")
	}
	page.Next = from
	for _, w := range box.Waiting {
		if w.Position < from || !now.Before(w.Expires) {
			continue
		}
		if limit > 0 && len(page.Items) == limit {
			page.More = true
			break
		}
		// Stop enclosing at the first miss. The file travels separately.
		if page.With == len(page.Items) && w.Size <= room {
			room -= w.Size
			page.With++
		}
		page.Items = append(page.Items, w)
		page.Next = w.Position + 1
	}
	return page, true, nil
}

// Delivered deletes the parcels that a recipient has. held is a wwap.held record
// whose signature the caller has verified. list has the names of the set when they
// came with it (SetNames) and is nil otherwise. A list with another root is refused.
func (m *Mailbox) Delivered(held *wwap.Record, list []string) (names []string, err error) { // MSH-046, MSH-048
	if held.Map("of")["kind"] != "set" {
		return nil, carryErr(wwap.BindingMismatch, "only a set speaks of parcels")
	}
	if list != nil && !listFits(held.Obj, list) {
		return nil, carryErr(wwap.BindingMismatch, "the names do not have the root of the record")
	}
	box := m.Boxes[boxKey(held.Str("issuer"))]
	if box == nil || held.Str("state") != "delivered" || held.Obj["withdrawn"] == true {
		return nil, nil // the word of a carrier or of somebody else deletes nothing
	}
	if list == nil {
		list = box.guessNames(held)
	}
	set := map[string]bool{}
	for _, name := range list {
		set[name] = true
	}
	box.Waiting = slices.DeleteFunc(box.Waiting, func(w *Waiting) bool {
		if set[w.Name] {
			names = append(names, w.Name)
			box.Gone[w.Name] = Gone{w.Group, w.Expires}
			box.deleteObjects(w.Name)
		}
		return set[w.Name]
	})
	return names, nil
}

// setMaxNames limits the names that SetNames gives. Few tiles that name each other
// could stand for very many.
const setMaxNames = 4096

// SetNames gives the names of a set from its tiles, which came as objects or were
// fetched by name. It is nil when a tile is missing or the set is too long.
func SetNames(held *wwap.Record, tiles TileSource) []string { // MSH-004, MSH-012
	count, err := counterOf(held.Obj["count"])
	if err != nil || count == 0 || count > setMaxNames {
		return nil
	}
	sizes := []uint64{count} // names on each level, the lowest first
	for sizes[len(sizes)-1] > tileNames {
		sizes = append(sizes, tilesFor(sizes[len(sizes)-1]))
	}
	names := []string{held.Str("root")}
	for _, size := range slices.Backward(sizes) {
		var below []string
		for i, name := range names {
			tile, ok := tiles(name)
			want := min(tileNames, size-tileNames*uint64(i)) * nameBytes // from the count, never from the data
			if !ok || uint64(len(tile)) != want || wwap.RawDigest(tile) != name {
				return nil
			}
			for d := range slices.Chunk(tile, nameBytes) {
				below = append(below, textOf(d))
			}
		}
		names = below
	}
	return names
}

// guessMost limits the names that guessNames hashes for one record.
const guessMost = 1 << 14

// guessNames looks for a run of waiting parcels with the root of the record, first
// from the oldest one on. The record holds only root and count, and the text names no
// way for the list. A record with a made-up root must not cost much, so in a large box
// only the first runs are tried, and the recipient sends the tiles (SetNames).
func (b *Box) guessNames(held *wwap.Record) []string {
	count, err := counterOf(held.Obj["count"])
	if err != nil || count == 0 || count > uint64(len(b.Waiting)) {
		return nil
	}
	var names []string
	for _, w := range b.Waiting {
		names = append(names, w.Name)
	}
	n := int(count)
	for i := 0; i+n <= len(names) && (i == 0 || (i+1)*n <= guessMost); i++ {
		if run := names[i : i+n]; Root(run) == held.Str("root") {
			return run
		}
	}
	return nil
}

// Expire drops every parcel whose period has ended. The caller leaves this out while
// it does not trust its clock (MSH-031).
func (m *Mailbox) Expire(now time.Time) {
	for _, b := range m.Boxes {
		b.Waiting = slices.DeleteFunc(b.Waiting, func(w *Waiting) bool {
			if !now.Before(w.Expires) {
				b.deleteObjects(w.Name)
				return true
			}
			return false
		})
		for name, g := range b.Gone {
			if !now.Before(g.Expires) {
				delete(b.Gone, name)
			}
		}
	}
}

// Outbox keeps the own copy of each parcel that this node sent. JSON of the whole
// struct is its durable form.
type Outbox struct { // MSH-048
	Sent []*Sent
}

// Sent is one parcel that has no signed result of its recipient yet.
type Sent struct {
	Name, To string
	Expires  time.Time
	Record   []byte   // C(record)
	Carriers []string // who signed that they took it. That is no delivery
}

// Keep stores a parcel before it is handed over.
func (o *Outbox) Keep(record map[string]any, now time.Time) (*Sent, error) {
	p, err := OpenParcel(record, now)
	if err != nil {
		return nil, err
	}
	for _, s := range o.Sent {
		if s.Name == p.Name {
			return s, nil
		}
	}
	c, err := wwap.Canonical(record)
	if err != nil {
		return nil, err
	}
	s := &Sent{Name: p.Name, To: p.To, Expires: p.Expires, Record: c}
	o.Sent = append(o.Sent, s)
	return s, nil
}

// outboxCarriers limits the carriers that are remembered for one parcel, because
// anybody who knows its name can say that it took it.
const outboxCarriers = 8

// Took takes a wwap.held record of kind set whose signature the caller has verified,
// and the names of the set. Only `delivered` by the recipient ends the duty to keep the
// copy. done names the copies that this ended.
func (o *Outbox) Took(held *wwap.Record, list []string) (done []string, err error) { // MSH-048
	if held.Map("of")["kind"] != "set" || !listFits(held.Obj, list) {
		return nil, carryErr(wwap.BindingMismatch, "the names are not the set of this record")
	}
	if held.Obj["withdrawn"] == true {
		return nil, nil
	}
	for _, s := range slices.Clone(o.Sent) {
		by := held.Str("issuer")
		switch {
		case !slices.Contains(list, s.Name):
		case by == s.To && held.Str("state") == "delivered":
			o.Answered(s.Name)
			done = append(done, s.Name)
		case !slices.Contains(s.Carriers, by) && len(s.Carriers) < outboxCarriers:
			s.Carriers = append(s.Carriers, by)
		}
	}
	return done, nil
}

// Answered drops the copy of a parcel for which a signed result of its recipient came.
func (o *Outbox) Answered(name string) {
	o.Sent = slices.DeleteFunc(o.Sent, func(s *Sent) bool { return s.Name == name })
}

// Expire drops the copies whose message has expired. As for a mailbox, the caller
// leaves this out while it does not trust its clock.
func (o *Outbox) Expire(now time.Time) {
	o.Sent = slices.DeleteFunc(o.Sent, func(s *Sent) bool { return !now.Before(s.Expires) })
}
