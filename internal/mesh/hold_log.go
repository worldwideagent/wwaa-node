package mesh

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// The holder keeps its records in one file of JSON lines. Each line is one change
// and carries a checksum. It takes effect whole or not at all. The bytes of the
// records stay in the file, and only what is needed to find them is in memory.
//
//	{"crc":"1a2b3c4d","change":{...},"record":{...}}
//	{"crc":"1a2b3c4d","change":{...},"object":"base64url"}
//
// After a crash the last line can be torn. It is cut off when the file is opened.
// When more than half of the file says nothing any more, a new file is written
// beside it, a little at each change, and then takes its place.

// change is what one line says. Several parts of one line belong together.
type change struct {
	Start    *startOf             `json:"start,omitempty"` // first line of every file
	Add      *item                `json:"add,omitempty"`
	Remember *item                `json:"remember,omitempty"` // an unlisted revocation kept for WIR-021
	Drop     []string             `json:"drop,omitempty"`     // these records are gone, their marks stay
	Leave    []leave              `json:"leave,omitempty"`    // records that lost their place under one key
	Marks    map[string]*Mark     `json:"marks,omitempty"`    // by slot
	Nonces   map[string]time.Time `json:"nonces,omitempty"`   // signed find questions, by issuer and nonce (MSH-018)
	Right    map[string]time.Time `json:"right,omitempty"`    // record: until when its signer has the right
	Seen     map[string]time.Time `json:"seen,omitempty"`     // record: when it was last offered
	Brought  map[string]string    `json:"brought,omitempty"`  // record: another address group that brought a copy (MSH-039)
	Floor    map[string]int64     `json:"floor,omitempty"`    // identity: highest sequence that was verified
	Ended    map[string]int64     `json:"ended,omitempty"`    // identity: went on after this sequence to keys that we cannot check
}

type startOf struct {
	Self   string `json:"self"`
	Mesh   string `json:"mesh"`
	Order  string `json:"order"`  // name of the order of arrival (MSH-019)
	Secret string `json:"secret"` // for the random half of a full key (MSH-039)
	Next   uint64 `json:"next"`   // positions below this one were given out
}

type leave struct {
	Name string  `json:"name"`
	Key  ListKey `json:"key"`
}

// span says where the bytes of a record stand. file counts the files that this
// process has written, so that a span of an older file is recognised.
type span struct {
	file     int
	off      int64
	n        int32 // bytes of the record, or of the base64url text of an object
	line     int32 // bytes of the whole line
	isObject bool
}

// logFile is one file. Lines wait in buf until flush, which a call of the holder does
// before it returns. So everything that was reported has left this process.
type logFile struct {
	f    *os.File
	no   int
	size int64 // with buf
	buf  []byte
}

func (l *logFile) add(line []byte) (off int64) {
	off = l.size
	l.buf = append(l.buf, line...)
	l.size += int64(len(line))
	return off
}

func (l *logFile) flush() error {
	if len(l.buf) == 0 {
		return nil
	}
	if _, err := l.f.WriteAt(l.buf, l.size-int64(len(l.buf))); err != nil {
		return err // buf stays, and the next flush writes it over what stands there
	}
	if l.buf = l.buf[:0]; cap(l.buf) > bufMost {
		l.buf = nil
	}
	return nil
}

func (l *logFile) read(b []byte, off int64) error {
	if start := l.size - int64(len(l.buf)); off >= start {
		copy(b, l.buf[off-start:])
		return nil
	}
	_, err := l.f.ReadAt(b, off)
	return err
}

const bufMost = 1 << 20

type journal struct {
	path   string
	cur    logFile
	next   *logFile // the new file while it is being written
	files  int      // files so far, so that no number is used twice
	dirty  bool
	synced time.Time
}

const nextSuffix = ".new"

var (
	crcOpen     = []byte(`{"crc":"`)
	changeOpen  = []byte(`","change":`)
	recordOpen  = []byte(`,"record":`)
	objectOpen  = []byte(`,"object":"`)
	errDamaged  = errors.New("damaged line")
	lineMostLen = 1 << 20
)

// encodeLine writes one line. payload is nil, a record in canonical form or the
// text of an object. It returns where the payload begins.
func encodeLine(c *change, payload []byte, isObject bool) (line []byte, at int, err error) {
	head, err := json.Marshal(c)
	if err != nil {
		return nil, 0, err
	}
	b := make([]byte, 0, len(head)+len(payload)+48)
	b = append(append(append(append(b, crcOpen...), "00000000"...), changeOpen...), head...)
	if payload != nil {
		if isObject {
			b = append(b, objectOpen...)
		} else {
			b = append(b, recordOpen...)
		}
		at = len(b)
		b = append(b, payload...)
		if isObject {
			b = append(b, '"')
		}
	}
	b = append(b, '}')
	sum := crc32.ChecksumIEEE(b[16:])
	hex.Encode(b[8:16], []byte{byte(sum >> 24), byte(sum >> 16), byte(sum >> 8), byte(sum)})
	return append(b, '\n'), at, nil
}

// decodeLine is the reverse. at and n are the place of the payload in the line.
func decodeLine(line []byte) (c *change, at, n int, isObject bool, err error) {
	if len(line) < 32 || !bytes.HasPrefix(line, crcOpen) || line[len(line)-1] != '}' {
		return nil, 0, 0, false, errDamaged
	}
	want, err := strconv.ParseUint(string(line[8:16]), 16, 32)
	if err != nil || crc32.ChecksumIEEE(line[16:]) != uint32(want) || !bytes.HasPrefix(line[16:], changeOpen) {
		return nil, 0, 0, false, errDamaged
	}
	start := 16 + len(changeOpen)
	if start >= len(line)-1 || line[start] != '{' {
		return nil, 0, 0, false, errDamaged
	}
	// Decode the change object first so a fact named "record" or "object" inside it
	// cannot be mistaken for the outer payload member (MSH-010, MSH-061).
	dec := json.NewDecoder(bytes.NewReader(line[start:]))
	c = &change{}
	if err := dec.Decode(c); err != nil {
		return nil, 0, 0, false, errDamaged
	}
	end := start + int(dec.InputOffset())
	if end > len(line)-1 {
		return nil, 0, 0, false, errDamaged
	}
	rest := line[end : len(line)-1]
	switch {
	case len(rest) == 0:
	case bytes.HasPrefix(rest, recordOpen):
		at = end + len(recordOpen)
		n = len(line) - 1 - at
		if n <= 0 {
			return nil, 0, 0, false, errDamaged
		}
	case bytes.HasPrefix(rest, objectOpen) && len(rest) >= len(objectOpen)+1 && rest[len(rest)-1] == '"':
		at = end + len(objectOpen)
		n = len(line) - 2 - at
		isObject = true
	default:
		return nil, 0, 0, false, errDamaged
	}
	return c, at, n, isObject, nil
}

// openJournal opens or makes the file and calls apply for every good line. bad
// counts damaged lines before the end.
func openJournal(dir string, apply func(*change, span)) (j *journal, bad int, err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, 0, err
	}
	path := filepath.Join(dir, "records.jsonl")
	os.Remove(path + nextSuffix) // an unfinished copy says nothing that the file does not say
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, 0, err
	}
	syncDir(dir)
	j = &journal{path: path, cur: logFile{f: f, no: 1}, files: 1}
	end, bad, err := readLines(f, func(c *change, s span) {
		s.file = j.cur.no
		apply(c, s)
	})
	if err == nil {
		err = f.Truncate(end)
	}
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	j.cur.size = end
	return j, bad, nil
}

// readLines reads a file line by line. end is the end of the last whole line.
func readLines(f io.ReaderAt, apply func(*change, span)) (end int64, bad int, err error) {
	r := &lineReader{src: f, buf: make([]byte, 0, lineMostLen)}
	for {
		line, off, err := r.next()
		if err != nil {
			return 0, 0, err
		}
		if line == nil {
			return r.lineStart, bad, nil // a last line without an end was cut
		}
		c, at, n, isObject, derr := decodeLine(line)
		if derr != nil {
			bad++
			continue
		}
		apply(c, span{off: off + int64(at), n: int32(n), line: int32(len(line) + 1), isObject: isObject})
	}
}

// lineReader gives whole lines and where they begin.
type lineReader struct {
	src       io.ReaderAt
	buf       []byte
	at        int   // next unread byte of buf
	base      int64 // place of buf[0] in the file
	lineStart int64
	eof       bool
}

func (r *lineReader) next() (line []byte, off int64, err error) {
	from := r.at
	for {
		if i := bytes.IndexByte(r.buf[from:], '\n'); i >= 0 {
			line = r.buf[r.at : from+i]
			off = r.base + int64(r.at)
			r.at = from + i + 1
			r.lineStart = r.base + int64(r.at)
			return line, off, nil
		}
		if r.eof {
			return nil, 0, nil
		}
		// Keep the begun line and read more behind it.
		rest := copy(r.buf, r.buf[r.at:])
		r.base += int64(r.at)
		r.buf, r.at, from = r.buf[:rest], 0, rest
		if rest == cap(r.buf) {
			r.buf = append(make([]byte, 0, 2*cap(r.buf)), r.buf...)
		}
		n, err := r.src.ReadAt(r.buf[rest:cap(r.buf)], r.base+int64(rest))
		r.buf = r.buf[:rest+n]
		if err == io.EOF {
			r.eof = true
		} else if err != nil {
			return nil, 0, err
		}
	}
}

// write appends one line to the file, and to the new file while there is one. An
// error says that the line stands nowhere, now and later.
func (j *journal) write(c *change, payload []byte, isObject bool) (cur, next span, err error) {
	line, at, err := encodeLine(c, payload, isObject)
	if err != nil {
		return cur, next, err
	}
	if len(j.cur.buf) > bufMost {
		if err := j.flush(); err != nil {
			return cur, next, err
		}
	}
	place := func(l *logFile) span {
		return span{file: l.no, off: l.add(line) + int64(at), n: int32(len(payload)), line: int32(len(line)), isObject: isObject}
	}
	j.dirty = true
	cur = place(&j.cur)
	if j.next != nil {
		next = place(j.next)
	}
	return cur, next, nil
}

// flush gives the lines to the system. A process that is killed after it loses
// nothing.
func (j *journal) flush() error {
	if j.next != nil && j.next.flush() != nil {
		j.abandon() // the old file is complete
	}
	return j.cur.flush()
}

// read gives the payload of a line of the present file.
func (j *journal) read(s span) ([]byte, error) {
	b := make([]byte, s.n)
	return b, j.cur.read(b, s.off)
}

// sync brings the changes to the disk.
func (j *journal) sync(now time.Time) error {
	j.synced = now
	if !j.dirty {
		return nil
	}
	if err := j.flush(); err != nil {
		return err
	}
	if j.next != nil { // in small parts, so that finish has little left to do
		j.next.f.Sync()
	}
	err := j.cur.f.Sync()
	j.dirty = err != nil
	return err
}

// begin starts a new file with its first line.
func (j *journal) begin(c *change) error {
	f, err := os.OpenFile(j.path+nextSuffix, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	line, _, err := encodeLine(c, nil, false)
	if err != nil {
		f.Close()
		os.Remove(j.path + nextSuffix)
		return err
	}
	j.files++
	j.next = &logFile{f: f, no: j.files}
	j.next.add(line)
	return nil
}

// copyLine writes a change with its payload into the new file only.
func (j *journal) copyLine(c *change, payload []byte, isObject bool) (span, error) {
	line, at, err := encodeLine(c, payload, isObject)
	if err != nil {
		return span{}, err
	}
	s := span{file: j.next.no, off: j.next.add(line) + int64(at), n: int32(len(payload)), line: int32(len(line)), isObject: isObject}
	if len(j.next.buf) > bufMost {
		return s, j.next.flush()
	}
	return s, nil
}

// finish puts the new file in the place of the old one.
func (j *journal) finish() error {
	err := j.next.flush()
	if err == nil {
		err = j.next.f.Sync()
	}
	if err != nil {
		j.abandon()
		return err
	}
	if err := os.Rename(j.path+nextSuffix, j.path); err != nil {
		j.abandon()
		return err
	}
	syncDir(filepath.Dir(j.path))
	j.cur.f.Close()
	j.cur, j.next, j.dirty = *j.next, nil, false
	return nil
}

// syncDir brings the names of the files to the disk.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
}

func (j *journal) abandon() {
	if j.next != nil {
		j.next.f.Close()
		os.Remove(j.path + nextSuffix)
		j.next = nil
	}
}

func (j *journal) close() error {
	j.abandon()
	err := j.cur.flush()
	if err == nil {
		err = j.cur.f.Sync()
	}
	if e := j.cur.f.Close(); err == nil {
		err = e
	}
	return err
}
