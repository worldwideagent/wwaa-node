package carrier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha1"
	"errors"
	"strconv"
	"sync"
)

const (
	MaxEncodedValue = 999
	MaxItemBytes    = 1200
)

var (
	ErrOff       = errors.New("carrier: off")
	ErrMalformed = errors.New("carrier: malformed")
	ErrSize      = errors.New("carrier: size limit")
	ErrTarget    = errors.New("carrier: target mismatch")
	ErrKey       = errors.New("carrier: wrong key")
	ErrSignature = errors.New("carrier: invalid signature")
	ErrSequence  = errors.New("carrier: old sequence")
	ErrConflict  = errors.New("carrier: same sequence, different values")
	ErrNotFound  = errors.New("carrier: not found")
	ErrNoStart   = errors.New("carrier: no start addresses")
	ErrOffline   = errors.New("carrier: offline")
	ErrLimit     = errors.New("carrier: limit reached")
	ErrRate      = errors.New("carrier: rate limit")
)

type ID [20]byte

type Item struct {
	Key   []byte
	Seq   int64
	Sig   []byte
	Value []byte
}

type VerifyFunc func(key, message, signature []byte) bool

func Target(key []byte) ID { return sha1.Sum(key) }

func NewItem(private ed25519.PrivateKey, seq int64, value []byte) (Item, error) {
	if len(private) != ed25519.PrivateKeySize {
		return Item{}, ErrKey
	}
	item := Item{Key: private[32:], Seq: seq, Value: value}
	if err := checkItemShape(item); err != nil {
		return Item{}, err
	}
	item.Sig = ed25519.Sign(private, signingBuffer(seq, encode(bstr(value)), nil))
	return cloneItem(item), nil
}

func signingBuffer(seq int64, encodedValue, salt []byte) []byte {
	var out bytes.Buffer
	if len(salt) != 0 {
		out.WriteString("4:salt" + strconv.Itoa(len(salt)) + ":")
		out.Write(salt)
	}
	out.WriteString("3:seqi" + strconv.FormatInt(seq, 10) + "e1:v")
	out.Write(encodedValue)
	return out.Bytes()
}

func checkItemShape(item Item) error {
	switch {
	case len(item.Key) != ed25519.PublicKeySize:
		return ErrKey
	case item.Seq < 0:
		return ErrMalformed
	case len(encode(bstr(item.Value))) > MaxEncodedValue:
		return ErrSize
	}
	return nil
}

func VerifyItem(item Item, target ID, verify VerifyFunc) error {
	if err := checkItemShape(item); err != nil {
		return err
	}
	if len(item.Sig) != ed25519.SignatureSize {
		return ErrSignature
	}
	if Target(item.Key) != target {
		return ErrTarget
	}
	if verify == nil {
		verify = func(k, m, s []byte) bool { return ed25519.Verify(ed25519.PublicKey(k), m, s) }
	}
	if !verify(item.Key, signingBuffer(item.Seq, encode(bstr(item.Value)), nil), item.Sig) {
		return ErrSignature
	}
	return nil
}

func (item Item) Encode() ([]byte, error) {
	if err := checkItemShape(item); err != nil || len(item.Sig) != ed25519.SignatureSize {
		return nil, ErrMalformed
	}
	body := encode(bvalue{kind: bdict, dict: map[string]bvalue{
		"k": bstr(item.Key), "seq": bnum(item.Seq), "sig": bstr(item.Sig), "v": bstr(item.Value),
	}})
	if len(body) > MaxItemBytes {
		return nil, ErrSize
	}
	return body, nil
}

func ParseItem(body []byte) (Item, error) {
	if len(body) > MaxItemBytes {
		return Item{}, ErrSize
	}
	v, err := parseBencode(body)
	if err != nil || v.kind != bdict || len(v.dict) != 4 {
		return Item{}, ErrMalformed
	}
	item, err := itemFromDict(v.dict)
	if err != nil {
		return Item{}, err
	}
	if _, err = item.Encode(); err != nil {
		return Item{}, ErrMalformed
	}
	return item, nil
}

func itemFromDict(dict map[string]bvalue) (Item, error) {
	key, kok := dictString(dict, "k")
	seq, sok := dictInt(dict, "seq")
	sig, gok := dictString(dict, "sig")
	value, vok := dictString(dict, "v")
	if !kok || !sok || !gok || !vok {
		return Item{}, ErrMalformed
	}
	item := Item{Key: key, Seq: seq, Sig: sig, Value: value}
	if err := checkItemShape(item); err != nil {
		return Item{}, err
	}
	if len(sig) != ed25519.SignatureSize {
		return Item{}, ErrSignature
	}
	return cloneItem(item), nil
}

func cloneItem(item Item) Item {
	item.Key, item.Sig, item.Value = bytes.Clone(item.Key), bytes.Clone(item.Sig), bytes.Clone(item.Value)
	return item
}

type readerEntry struct {
	seq    int64
	item   *Item
	others [2]Item
}

type Reader struct {
	Verify VerifyFunc
	mu     sync.Mutex
	items  map[ID]readerEntry
}

func NewReader(verify VerifyFunc) *Reader { return &Reader{Verify: verify} }

func (r *Reader) Add(item Item) error {
	if err := VerifyItem(item, Target(item.Key), r.Verify); err != nil {
		return err
	}
	return r.addVerified(item)
}

func (r *Reader) addVerified(item Item) error {
	target := Target(item.Key)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.items == nil {
		r.items = make(map[ID]readerEntry)
	}
	entry, ok := r.items[target]
	if !ok || item.Seq > entry.seq {
		cp := cloneItem(item)
		r.items[target] = readerEntry{seq: item.Seq, item: &cp}
		return nil
	}
	if item.Seq < entry.seq {
		return ErrSequence
	}
	if entry.item == nil {
		return ErrConflict
	}
	if bytes.Equal(entry.item.Value, item.Value) {
		return nil
	}
	entry.others, entry.item = [2]Item{cloneItem(*entry.item), cloneItem(item)}, nil
	r.items[target] = entry
	return ErrConflict
}

func (r *Reader) Get(key []byte) (Item, bool) {
	if len(key) != ed25519.PublicKeySize {
		return Item{}, false
	}
	return r.get(Target(key))
}

// Sequence returns the highest sequence stored for key, including in a conflict.
func (r *Reader) Sequence(key []byte) (int64, bool) {
	if len(key) != ed25519.PublicKeySize {
		return 0, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.items[Target(key)]
	return entry.seq, ok
}

func (r *Reader) get(target ID) (Item, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.items[target]
	if !ok || entry.item == nil {
		return Item{}, false
	}
	return cloneItem(*entry.item), true
}

func (r *Reader) forget(target ID) {
	r.mu.Lock()
	delete(r.items, target)
	r.mu.Unlock()
}

// Snapshot returns the highest item, or both sides of a conflict, for each key.
func (r *Reader) Snapshot() []Item {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Item
	for _, entry := range r.items {
		if entry.item != nil {
			out = append(out, cloneItem(*entry.item))
		} else {
			out = append(out, cloneItem(entry.others[0]), cloneItem(entry.others[1]))
		}
	}
	return out
}

// Retain forgets items whose keys are not in keep.
func (r *Reader) Retain(keep [][]byte) {
	targets := make(map[ID]bool, len(keep))
	for _, key := range keep {
		if len(key) == ed25519.PublicKeySize {
			targets[Target(key)] = true
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for target := range r.items {
		if !targets[target] {
			delete(r.items, target)
		}
	}
}
