package mesh

import (
	"cmp"
	"encoding/binary"
	"hash/crc32"
	"math"
	"math/bits"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/worldwideagent/wwaa-node/internal/wwap"
)

// Bundle is one bundle of RFC 9171 in the form of MSH-051. Times are in
// milliseconds, Created since 2000-01-01T00:00:00Z.
type Bundle struct {
	To         string // identity of the next node
	From       string // identity in the source, a hint and never a proof. "" when it has another form
	Source     string // the source endpoint as text, for recognising a second copy
	Created    uint64 // 0: the sender had no trusted clock
	Sequence   uint64
	Lifetime   uint64
	Age        uint64
	HopLimit   uint64
	HopCount   uint64
	Fragment   bool
	Offset     uint64 // of a fragment
	Total      uint64 // of a fragment: bytes of the whole payload
	Payload    []byte
	hasAge     bool
	hasHops    bool
	bare, safe bool // the primary block has no checksum, and there is a BPSec block
	unwanted   bool // an unknown block asks to delete the bundle
}

// Numbers of RFC 9171.
const (
	bundleVersion    = 7
	bundleIsFragment = 1 // bundle processing control flag
	blockPayload     = 1
	blockAge         = 7
	blockHops        = 10
	blockPrevious    = 6  // the node before, RFC 9171 section 4.4.1
	blockSafe        = 11 // BPSec integrity, which can stand in place of the first checksum
	blockDeleteFlag  = 4  // delete the bundle if this block cannot be processed
	crcNone          = 0
	crc16            = 1
	crc32c           = 2
	schemeDTN        = 1
	schemeIPN        = 2
	bundleHopLimit   = 32
	bundleMaxText    = 1024 // characters of an endpoint
	bundleMaxNesting = 4    // of an endpoint in a scheme that we do not know
)

const bundleMaxLife = 30 * 24 * time.Hour

var bundleEpoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

// Copy tells two copies of one bundle, MSH-048. It saves work and proves nothing.
// Anybody can write any source, time and number into a bundle. So the digest of the
// payload belongs to it, or a stranger could send a false one first and the genuine
// one would be dropped as a second copy.
func (b *Bundle) Copy() string {
	parts := []string{b.Source, strconv.FormatUint(b.Created, 10), strconv.FormatUint(b.Sequence, 10)}
	if b.Fragment {
		parts = append(parts, strconv.FormatUint(b.Offset, 10), strconv.Itoa(len(b.Payload)))
	}
	return strings.Join(append(parts, wwap.RawDigest(b.Payload)), " ")
}

// ReadBundle reads a bundle from a stranger for the node self. A fragment comes
// back without puts, because its frames are not complete (JoinFragments).
func ReadBundle(raw []byte, self string, now time.Time) (*Bundle, []Put, error) { // MSH-051
	b, err := ParseBundle(raw)
	if err != nil {
		return nil, nil, err
	}
	if b.To != self {
		return b, nil, carryErr(wwap.BindingMismatch, "the bundle is for another node")
	}
	if err := b.checkNow(now); err != nil {
		return b, nil, err
	}
	if b.Fragment {
		return b, nil, nil
	}
	puts, err := payloadPuts(b.Payload)
	return b, puts, err
}

// checkNow refuses a bundle whose lifetime or hops are used up.
func (b *Bundle) checkNow(now time.Time) error {
	// Equal to the lifetime is the last instant, not yet older than it (MSH-051).
	if b.hasAge && b.Age > b.Lifetime {
		return carryErr(wwap.NotCurrent, "the bundle is older than its lifetime")
	}
	ms := now.Sub(bundleEpoch).Milliseconds()
	if b.Created > 0 && ms > 0 && uint64(ms) > b.Created && uint64(ms)-b.Created > b.Lifetime {
		return carryErr(wwap.NotCurrent, "the lifetime of the bundle has passed")
	}
	if b.HopCount > b.HopLimit {
		return carryErr(wwap.NotCurrent, "%d hops, the limit is %d", b.HopCount, b.HopLimit)
	}
	return nil
}

// payloadPuts reads one or more complete put request frames. A damaged one is a
// fault of the sender, because the checksum of the block was right.
func payloadPuts(payload []byte) ([]Put, error) {
	r := ScanPack(payload)
	if r.Err != nil {
		return nil, r.Err
	}
	return r.Puts, nil
}

// ParseBundle checks the form and the checksums of a bundle. Payload points into raw.
func ParseBundle(raw []byte) (*Bundle, error) {
	r := &cborReader{b: raw}
	if !r.literal(0x9f) {
		return nil, carryErr(wwap.Malformed, "a bundle is an array of indefinite length")
	}
	b := &Bundle{}
	if err := r.primaryBlock(b); err != nil {
		return nil, err
	}
	numbers := map[uint64]bool{0: true}
	for last := false; !last; {
		block, err := r.canonicalBlock()
		if err != nil {
			return nil, err
		}
		if numbers[block.number] {
			return nil, carryErr(wwap.Malformed, "block number %d occurs twice", block.number)
		}
		numbers[block.number] = true
		if err := b.take(block); err != nil {
			return nil, err
		}
		last = block.kind == blockPayload
	}
	if !r.literal(0xff) || r.i != len(raw) { // RFC 9171: the payload block is the last
		return nil, carryErr(wwap.Malformed, "the payload block does not end the bundle")
	}
	// Age and Hop Count may be absent. A receiver accepts every form RFC 9171 allows (MSH-051).
	if b.bare && !b.safe {
		return nil, carryErr(wwap.Malformed, "only BPSec takes the place of the first checksum")
	}
	if b.unwanted {
		return nil, carryErr(wwap.Malformed, "an unknown block asks to delete the bundle")
	}
	return b, nil
}

type bundleBlock struct {
	kind, number, flags, crc uint64
	data                     []byte
}

// take applies one block. Further blocks are accepted and have no effect.
func (b *Bundle) take(x *bundleBlock) error { // MSH-051, "Blocks"
	own := x.kind == blockPayload || x.kind == blockAge || x.kind == blockHops
	if !own {
		b.safe = b.safe || x.kind == blockSafe
		b.unwanted = b.unwanted || x.kind != blockPrevious && x.flags&blockDeleteFlag != 0
		return nil
	}
	// RFC 9171 allows CRC-16, CRC-32C or no checksum here, and any flags. The own form has CRC-32C and no flags.
	if x.crc > crc32c {
		return carryErr(wwap.Malformed, "block of type %d with an unknown checksum", x.kind)
	}
	d := &cborReader{b: x.data}
	var err error
	switch x.kind {
	case blockPayload:
		if x.number != 1 {
			return carryErr(wwap.Malformed, "the payload block has the number 1")
		}
		b.Payload = x.data
		return nil
	case blockAge:
		if b.hasAge {
			return carryErr(wwap.Malformed, "two Bundle Age blocks")
		}
		b.hasAge = true
		b.Age, err = d.uint()
	case blockHops:
		if b.hasHops {
			return carryErr(wwap.Malformed, "two Hop Count blocks")
		}
		b.hasHops = true
		if err = d.array(2); err == nil {
			b.HopLimit, err = d.uint()
		}
		if err == nil {
			b.HopCount, err = d.uint()
		}
		if err == nil && (b.HopLimit < 1 || b.HopLimit > 255) {
			err = carryErr(wwap.Malformed, "hop limit %d", b.HopLimit)
		}
	}
	if err == nil && d.i != len(d.b) {
		err = carryErr(wwap.Malformed, "bytes after the data of a block")
	}
	return err
}

// primaryBlock is RFC 9171 section 4.3.1.
func (r *cborReader) primaryBlock(b *Bundle) error {
	start := r.i
	n, err := r.arrayHead()
	if err != nil {
		return err
	}
	var version, flags, crc uint64
	for _, p := range []*uint64{&version, &flags, &crc} {
		if *p, err = r.uint(); err != nil {
			return err
		}
	}
	b.Fragment = flags&bundleIsFragment != 0
	want := 8
	if b.Fragment {
		want = 10
	}
	if b.bare = crc == crcNone; !b.bare {
		want++
	}
	if version != bundleVersion || crc > crc32c || n != want {
		return carryErr(wwap.Malformed, "the primary block has not the form of MSH-051")
	}
	var to, report string
	for _, p := range []*string{&to, &b.Source, &report} {
		if *p, err = r.endpoint(); err != nil {
			return err
		}
	}
	if b.To, err = nodeOf(to, "/msg"); err != nil {
		return err
	}
	b.From, _ = nodeOf(b.Source, "/") // a hint, so another form is no fault
	if err = r.array(2); err != nil {
		return err
	}
	fields := []*uint64{&b.Created, &b.Sequence, &b.Lifetime}
	if b.Fragment {
		fields = append(fields, &b.Offset, &b.Total)
	}
	for _, p := range fields {
		if *p, err = r.uint(); err != nil {
			return err
		}
	}
	return r.checksum(start, crc)
}

// canonicalBlock is RFC 9171 section 4.3.2.
func (r *cborReader) canonicalBlock() (*bundleBlock, error) {
	start := r.i
	n, err := r.arrayHead()
	if err != nil {
		return nil, err
	}
	x := &bundleBlock{}
	for _, p := range []*uint64{&x.kind, &x.number, &x.flags, &x.crc} {
		if *p, err = r.uint(); err != nil {
			return nil, err
		}
	}
	if x.data, err = r.bytes(); err != nil {
		return nil, err
	}
	want := 6
	if x.crc == crcNone {
		want = 5
	}
	if n != want {
		return nil, carryErr(wwap.Malformed, "a block with %d members", n)
	}
	return x, r.checksum(start, x.crc)
}

// checksum reads the CRC at the end of the block that began at start. It is
// computed over the block with zeros in its place, RFC 9171 section 4.2.1.
func (r *cborReader) checksum(start int, kind uint64) error {
	if kind == crcNone {
		return nil
	}
	end := r.i
	got, err := r.bytes()
	if err != nil {
		return err
	}
	switch {
	case kind == crc16 && len(got) == 2:
		sum := crc16x25(r.b[start:end], []byte{0x42, 0, 0})
		if sum == binary.BigEndian.Uint16(got) {
			return nil
		}
	case kind == crc32c && len(got) == 4:
		if crcC(r.b[start:end], []byte{0x44, 0, 0, 0, 0}) == binary.BigEndian.Uint32(got) {
			return nil
		}
	}
	return carryErr(wwap.Malformed, "the checksum of a block is wrong")
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func crcC(parts ...[]byte) uint32 {
	sum := uint32(0)
	for _, p := range parts {
		sum = crc32.Update(sum, castagnoli, p)
	}
	return sum
}

// crc16x25 is the CRC-16 of RFC 9171 for blocks of other senders.
func crc16x25(parts ...[]byte) uint16 {
	const poly = 0x8408 // 0x1021 with its bits reversed
	sum := uint16(0xffff)
	for _, p := range parts {
		for _, c := range p {
			sum ^= uint16(c)
			for range 8 {
				if sum&1 != 0 {
					sum = sum>>1 ^ poly
				} else {
					sum >>= 1
				}
			}
		}
	}
	return ^sum
}

// nodeEndpoint and nodeOf change between an identity name and its endpoint, with
// a full stop for the colon.
func nodeEndpoint(id, service string) string { // MSH-051
	return "dtn://" + strings.Replace(id, ":", ".", 1) + service
}

func nodeOf(endpoint, service string) (string, error) {
	s, ok1 := strings.CutPrefix(endpoint, "dtn://")
	s, ok2 := strings.CutSuffix(s, service)
	id := strings.Replace(s, ".", ":", 1)
	if !ok1 || !ok2 || strings.Contains(s, ":") {
		return "", carryErr(wwap.Malformed, "an endpoint that names no node")
	}
	return id, wwap.CheckDigestText(id)
}

// endpoint reads an endpoint and gives its text. Of an unknown scheme it gives
// only the number.
func (r *cborReader) endpoint() (string, error) { // RFC 9171 section 4.2.5.1
	if err := r.array(2); err != nil {
		return "", err
	}
	scheme, err := r.uint()
	if err != nil {
		return "", err
	}
	switch {
	case scheme == schemeDTN && r.literal(0x00):
		return "dtn:none", nil
	case scheme == schemeDTN:
		s, err := r.text()
		return "dtn:" + s, err
	case scheme == schemeIPN:
		if err := r.array(2); err != nil {
			return "", err
		}
		node, err := r.uint()
		if err != nil {
			return "", err
		}
		service, err := r.uint()
		return "ipn:" + strconv.FormatUint(node, 10) + "." + strconv.FormatUint(service, 10), err
	}
	return "scheme " + strconv.FormatUint(scheme, 10), r.skip(bundleMaxNesting)
}

// cborReader reads the part of RFC 8949 that a bundle needs. A number has its
// shortest form, a length is never above the bytes that are left, and only skip
// goes deeper than the caller itself, with a limit.
type cborReader struct {
	b []byte
	i int
}

const (
	cborUint  = 0
	cborNeg   = 1
	cborBytes = 2
	cborText  = 3
	cborArray = 4
	cborMap   = 5
	cborTag   = 6
	cborOther = 7 // true, false, null and floating-point numbers
)

func (r *cborReader) literal(c byte) bool {
	if r.i < len(r.b) && r.b[r.i] == c {
		r.i++
		return true
	}
	return false
}

// head reads the first byte of an item and the number that belongs to it.
func (r *cborReader) head() (major byte, n uint64, err error) {
	if r.i >= len(r.b) {
		return 0, 0, carryErr(wwap.Malformed, "the bundle ends too early")
	}
	c := r.b[r.i]
	r.i++
	major, n = c>>5, uint64(c&31)
	if n < 24 {
		return major, n, nil
	}
	if n > 27 {
		return 0, 0, carryErr(wwap.Malformed, "an indefinite or reserved length")
	}
	size := 1 << (n - 24)
	if len(r.b)-r.i < size {
		return 0, 0, carryErr(wwap.Malformed, "the bundle ends too early")
	}
	n = 0
	for _, x := range r.b[r.i : r.i+size] {
		n = n<<8 | uint64(x)
	}
	r.i += size
	least := []uint64{0: 24, 1: 1 << 8, 2: 1 << 16, 3: 1 << 32}[bits.TrailingZeros(uint(size))]
	if n < least && major != cborOther { // the bytes of a floating-point number have no shorter form here
		return 0, 0, carryErr(wwap.Malformed, "a number that is not in its shortest form")
	}
	return major, n, nil
}

func (r *cborReader) want(major byte) (uint64, error) {
	m, n, err := r.head()
	if err == nil && m != major {
		err = carryErr(wwap.Malformed, "CBOR type %d expected, %d found", major, m)
	}
	return n, err
}

func (r *cborReader) uint() (uint64, error) { return r.want(cborUint) }

// arrayHead gives the number of items of an array. Each needs at least one byte.
func (r *cborReader) arrayHead() (int, error) {
	n, err := r.want(cborArray)
	if err == nil && n > uint64(len(r.b)-r.i) {
		err = carryErr(wwap.Malformed, "an array longer than the bundle")
	}
	return int(n), err
}

func (r *cborReader) array(want int) error {
	n, err := r.arrayHead()
	if err == nil && n != want {
		err = carryErr(wwap.Malformed, "an array of %d items, %d expected", n, want)
	}
	return err
}

func (r *cborReader) bytes() ([]byte, error) {
	n, err := r.want(cborBytes)
	if err != nil {
		return nil, err
	}
	return r.next(n)
}

func (r *cborReader) text() (string, error) {
	n, err := r.want(cborText)
	if err != nil {
		return "", err
	}
	b, err := r.next(n)
	if err != nil {
		return "", err
	}
	if len(b) > bundleMaxText || !utf8.Valid(b) {
		return "", carryErr(wwap.Malformed, "an endpoint that is too long or no text")
	}
	return string(b), nil
}

// next gives n bytes without a copy.
func (r *cborReader) next(n uint64) ([]byte, error) {
	if n > uint64(len(r.b)-r.i) {
		return nil, carryErr(wwap.Malformed, "a length beyond the end of the bundle")
	}
	b := r.b[r.i : r.i+int(n)]
	r.i += int(n)
	return b, nil
}

// skip passes over one item of any type, at most depth levels deep. Every item
// takes at least one byte, so the work is never above the length of the input.
func (r *cborReader) skip(depth int) error {
	if depth == 0 {
		return carryErr(wwap.Malformed, "nested too deeply")
	}
	major, n, err := r.head()
	if err != nil {
		return err
	}
	items := uint64(0)
	switch major {
	case cborBytes, cborText:
		_, err = r.next(n)
		return err
	case cborTag:
		items = 1
	case cborArray, cborMap:
		if n > uint64(len(r.b)-r.i) {
			return carryErr(wwap.Malformed, "an array longer than the bundle")
		}
		items = n
		if major == cborMap {
			items = 2 * n
		}
	}
	for ; items > 0; items-- {
		if err := r.skip(depth - 1); err != nil {
			return err
		}
	}
	return nil
}

// JoinFragments gives the payload of a bundle that arrived in parts, for ReadPack. It
// is nil without an error while a part is missing. The source of a fragment is a hint,
// so a stranger can spoil the payload with a false part.
func JoinFragments(parts []*Bundle) ([]byte, error) { // RFC 9171 section 5.9
	if len(parts) == 0 {
		return nil, nil
	}
	parts = slices.Clone(parts)
	slices.SortStableFunc(parts, func(a, b *Bundle) int { return cmp.Compare(a.Offset, b.Offset) })
	f, out := parts[0], []byte{}
	for _, p := range parts {
		if !p.Fragment || p.Source != f.Source || p.Created != f.Created || p.Sequence != f.Sequence || p.Total != f.Total {
			return nil, carryErr(wwap.BindingMismatch, "these fragments do not belong together")
		}
		end := p.Offset + uint64(len(p.Payload))
		if end < p.Offset || end > p.Total {
			return nil, carryErr(wwap.Malformed, "a fragment reaches beyond the payload")
		}
		have := uint64(len(out))
		if p.Offset > have {
			return nil, nil
		}
		if end > have {
			out = append(out, p.Payload[have-p.Offset:]...)
		}
	}
	if uint64(len(out)) < f.Total {
		return nil, nil
	}
	return out, nil
}

// NewBundle packs frames for the next node. seq never repeats for one creation
// time. Without a trusted clock pass trusted false and a stored number that never
// starts again. agreed says that both sides accept that a carrier can read private
// records.
func NewBundle(to, from string, puts []Put, agreed bool, now time.Time, trusted bool, seq uint64) (*Bundle, error) { // MSH-051
	if len(puts) == 0 {
		return nil, carryErr(wwap.Malformed, "a bundle has at least one frame")
	}
	if t := PrivateTypes(puts); len(t) > 0 && !agreed { // MSH-047
		return nil, carryErr(wwap.NotWanted, "%s needs a sealed parcel or the consent of both sides", t[0])
	}
	b := &Bundle{To: to, From: from, Source: nodeEndpoint(from, "/"), Sequence: seq, HopLimit: bundleHopLimit, hasAge: true, hasHops: true}
	if trusted = trusted && now.After(bundleEpoch); trusted {
		b.Created = uint64(now.Sub(bundleEpoch).Milliseconds())
	}
	life := bundleMaxLife
	for _, p := range puts {
		f, err := PutFrame(p)
		if err != nil {
			return nil, err
		}
		b.Payload = append(b.Payload, f...)
		for _, r := range p.Records { // not longer than the period of what is inside
			if left, ok := periodLeft(r, now, trusted); ok {
				life = min(life, left)
			}
		}
	}
	if life <= 0 {
		return nil, carryErr(wwap.NotCurrent, "a record inside has expired")
	}
	b.Lifetime = uint64(life.Milliseconds())
	return b, nil
}

// periodLeft is the rest of the period of a record. A sender without a trusted clock
// does not know it, and takes the whole period where the record states one.
func periodLeft(r map[string]any, now time.Time, trusted bool) (left time.Duration, ok bool) {
	s, _ := r["expires_at"].(string)
	end, err := wwap.ParseInstant(s)
	if err != nil {
		return 0, false
	}
	if !trusted {
		s, _ = r["issued_at"].(string)
		if now, err = wwap.ParseInstant(s); err != nil {
			return 0, false
		}
	}
	return end.Sub(now), true
}

// Encode writes the bundle with the four blocks of MSH-051 in this order. The age
// is the time since the sender made it, for a bundle that waited. It writes whole
// bundles and no fragments.
func (b *Bundle) Encode() []byte { // MSH-051
	p := cborHead(nil, cborArray, 9)
	for _, n := range []uint64{bundleVersion, 0, crc32c} {
		p = cborHead(p, cborUint, n)
	}
	p = appendEndpoint(p, nodeEndpoint(b.To, "/msg"))
	p = appendEndpoint(p, nodeEndpoint(b.From, "/"))
	p = appendEndpoint(p, "dtn:none") // no status reports
	p = cborHead(p, cborArray, 2)
	for _, n := range []uint64{b.Created, b.Sequence, b.Lifetime} {
		p = cborHead(p, cborUint, n)
	}
	out := append([]byte{0x9f}, withCRC(p)...)
	hops := cborHead(cborHead(cborHead(nil, cborArray, 2), cborUint, b.HopLimit), cborUint, b.HopCount)
	out = append(out, encodeBlock(blockAge, 2, cborHead(nil, cborUint, b.Age))...)
	out = append(out, encodeBlock(blockHops, 3, hops)...)
	out = append(out, encodeBlock(blockPayload, 1, b.Payload)...)
	return append(out, 0xff)
}

func encodeBlock(kind, number uint64, data []byte) []byte {
	p := cborHead(nil, cborArray, 6)
	for _, n := range []uint64{kind, number, 0, crc32c} {
		p = cborHead(p, cborUint, n)
	}
	p = cborHead(p, cborBytes, uint64(len(data)))
	return withCRC(append(p, data...))
}

func withCRC(block []byte) []byte {
	sum := crcC(block, []byte{0x44, 0, 0, 0, 0})
	return binary.BigEndian.AppendUint32(append(block, 0x44), sum)
}

func appendEndpoint(p []byte, text string) []byte {
	p = cborHead(cborHead(p, cborArray, 2), cborUint, schemeDTN)
	if text == "dtn:none" {
		return append(p, 0)
	}
	s := strings.TrimPrefix(text, "dtn:")
	return append(cborHead(p, cborText, uint64(len(s))), s...)
}

// cborHead writes the first bytes of an item with the shortest number.
func cborHead(p []byte, major byte, n uint64) []byte {
	switch {
	case n < 24:
		return append(p, major<<5|byte(n))
	case n <= math.MaxUint8:
		return append(p, major<<5|24, byte(n))
	case n <= math.MaxUint16:
		return binary.BigEndian.AppendUint16(append(p, major<<5|25), uint16(n))
	case n <= math.MaxUint32:
		return binary.BigEndian.AppendUint32(append(p, major<<5|26), uint32(n))
	}
	return binary.BigEndian.AppendUint64(append(p, major<<5|27), n)
}
