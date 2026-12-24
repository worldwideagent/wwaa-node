package carrier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func testKey(t *testing.T, seed byte) ed25519.PrivateKey {
	t.Helper()
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func TestBEP44Vectors(t *testing.T) {
	key, _ := hex.DecodeString("77ff84905a91936367c01360803104f92432fcd904a43511876df5cdf3e7e548")
	signature, _ := hex.DecodeString("305ac8aeb6c9c151fa120f120ea2cfb923564e11552d06a5d856091e5e853cff1260d3f39e4999684aa92eb73ffd136e6f4f3ecbfda0ce53a1608ecd7ae21f01")
	item := Item{Key: key, Seq: 1, Sig: signature, Value: []byte("Hello World!")}
	if err := VerifyItem(item, Target(key), nil); err != nil {
		t.Fatalf("mutable vector: %v", err)
	}
	if got := string(signingBuffer(1, encode(bstr(item.Value)), nil)); got != "3:seqi1e1:v12:Hello World!" {
		t.Fatalf("signing buffer %q", got)
	}
	target := Target(item.Key)
	if got := hex.EncodeToString(target[:]); got != "4a533d47ec9c7d95b1ad75f576cffc641853b750" {
		t.Fatalf("target %s", got)
	}
	salt := []byte("foobar")
	saltedSignature, _ := hex.DecodeString("6834284b6b24c3204eb2fea824d82f88883a3d95e8b4a21b8c0ded553d17d17ddf9a8a7104b1258f30bed3787e6cb896fca78c58f8e03b5f18f14951a87d9a08")
	if !ed25519.Verify(ed25519.PublicKey(key), signingBuffer(1, encode(bstr(item.Value)), salt), saltedSignature) {
		t.Fatal("salted mutable vector")
	}
	saltedTarget := sha1.Sum(append(append([]byte(nil), item.Key...), salt...))
	if got := hex.EncodeToString(saltedTarget[:]); got != "411eba73b6f087ca51a3795d9c8c938d365e32c1" {
		t.Fatalf("salted target %s", got)
	}
	immutable := sha1.Sum(encode(bstr(item.Value)))
	if got := hex.EncodeToString(immutable[:]); got != "e5f96f6f38320f0f33959cb4d3d656452117aadb" {
		t.Fatalf("immutable target %s", got)
	}
}

func TestItemRulesAndLimits(t *testing.T) {
	private := testKey(t, 1)
	valid, err := NewItem(private, 7, []byte("card"))
	if err != nil {
		t.Fatal(err)
	}
	target := Target(valid.Key)
	tests := []struct {
		name string
		edit func(*Item)
		want error
	}{
		{"valid", func(*Item) {}, nil},
		{"short key", func(i *Item) { i.Key = i.Key[:31] }, ErrKey},
		{"long key", func(i *Item) { i.Key = append(i.Key, 0) }, ErrKey},
		{"negative sequence", func(i *Item) { i.Seq = -1 }, ErrMalformed},
		{"wrong target", func(i *Item) { i.Key = bytes.Repeat([]byte{9}, 32) }, ErrTarget},
		{"short signature", func(i *Item) { i.Sig = i.Sig[:63] }, ErrSignature},
		{"bad signature", func(i *Item) { i.Sig[0]++ }, ErrSignature},
		{"encoded value 999", func(i *Item) { i.Value = make([]byte, 995); signTestItem(i, private) }, nil},
		{"encoded value 1000", func(i *Item) { i.Value = make([]byte, 996); signTestItem(i, private) }, ErrSize},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			item := cloneItem(valid)
			test.edit(&item)
			err := VerifyItem(item, target, nil)
			if !errors.Is(err, test.want) {
				t.Fatalf("got %v, want %v", err, test.want)
			}
		})
	}
}

func signTestItem(item *Item, private ed25519.PrivateKey) {
	item.Sig = ed25519.Sign(private, signingBuffer(item.Seq, encode(bstr(item.Value)), nil))
}

func TestItemBodyLimitsAndCanonicalForm(t *testing.T) {
	item, _ := NewItem(testKey(t, 2), 1, []byte("card"))
	body, err := item.Encode()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ParseItem(body)
	if err != nil || !bytes.Equal(decoded.Value, item.Value) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := ParseItem(make([]byte, MaxItemBytes)); !errors.Is(err, ErrMalformed) {
		t.Fatalf("at 1200: %v", err)
	}
	if _, err := ParseItem(make([]byte, MaxItemBytes+1)); !errors.Is(err, ErrSize) {
		t.Fatalf("at 1201: %v", err)
	}
	bad := []byte(body)
	bad = append(bad, 'e')
	if _, err := ParseItem(bad); err == nil {
		t.Fatal("accepted trailing data")
	}
}

func TestReaderSequenceAndConflict(t *testing.T) {
	private := testKey(t, 3)
	reader := NewReader(nil)
	item5, _ := NewItem(private, 5, []byte("five"))
	item4, _ := NewItem(private, 4, []byte("four"))
	item5other, _ := NewItem(private, 5, []byte("other"))
	item6, _ := NewItem(private, 6, []byte("six"))
	if err := reader.Add(item5); err != nil {
		t.Fatal(err)
	}
	if err := reader.Add(item4); !errors.Is(err, ErrSequence) {
		t.Fatalf("lower: %v", err)
	}
	if err := reader.Add(item5); err != nil {
		t.Fatalf("identical: %v", err)
	}
	if err := reader.Add(item5other); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if _, ok := reader.Get(item5.Key); ok {
		t.Fatal("used a conflicted value")
	}
	if err := reader.Add(item5); !errors.Is(err, ErrConflict) {
		t.Fatalf("conflict was forgotten: %v", err)
	}
	if err := reader.Add(item6); err != nil {
		t.Fatal(err)
	}
	got, ok := reader.Get(item5.Key)
	if !ok || string(got.Value) != "six" {
		t.Fatalf("higher did not resolve: %+v, %v", got, ok)
	}
	bad := cloneItem(item6)
	bad.Sig[0]++
	if err := reader.Add(bad); !errors.Is(err, ErrSignature) {
		t.Fatalf("bad higher sequence: %v", err)
	}
	if got, _ = reader.Get(item5.Key); got.Seq != 6 {
		t.Fatalf("bad signature changed mark to %d", got.Seq)
	}
}

func TestStrictBencodingAndDepth(t *testing.T) {
	valid := []string{"0:", "1:a", "i0e", "i-1e", "le", "l0:e", "de", "d1:ai1e1:b1:xe"}
	invalid := []string{"", "00:", "01:a", "i00e", "i-0e", "i01e", "ie", "1:", "d1:bi1e1:ai2ee", "d1:ai1e1:ai2ee", "l0:", "3:ab"}
	for _, input := range valid {
		if _, err := parseBencode([]byte(input)); err != nil {
			t.Errorf("valid %q: %v", input, err)
		}
	}
	for _, input := range invalid {
		if _, err := parseBencode([]byte(input)); err == nil {
			t.Errorf("invalid %q accepted", input)
		}
	}
	atLimit := strings.Repeat("l", maxDepth) + "0:" + strings.Repeat("e", maxDepth)
	beyond := "l" + atLimit + "e"
	if _, err := parseBencode([]byte(atLimit)); err != nil {
		t.Fatalf("depth %d: %v", maxDepth, err)
	}
	if _, err := parseBencode([]byte(beyond)); err == nil {
		t.Fatalf("depth %d accepted", maxDepth+1)
	}
	if _, err := parseBencode(make([]byte, maxWireBytes+1)); err == nil {
		t.Fatal("oversize packet accepted")
	}
}
