package wwap

import (
	"bytes"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSlhSizes(t *testing.T) {
	for s, w := range map[string]int{"slh-dsa-shake-128s": 7856, "slh-dsa-shake-128f": 17088, "slh-dsa-shake-256s": 29792} {
		if g := slhSuites[s].sigLen(); g != w {
			t.Fatalf("%s: %d, want %d", s, g, w)
		}
	}
}

func TestSlhSelf(t *testing.T) {
	k := NewSlhKey("slh-dsa-shake-128f", bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16), bytes.Repeat([]byte{3}, 16))
	m := []byte("hello")
	s := k.Sign(m)
	if !slhVerify(k.p, k.Public(), m, s) {
		t.Fatal("own signature refused")
	}
	for _, i := range []int{0, 20, 9000, len(s) - 1} {
		b := bytes.Clone(s)
		b[i] ^= 1
		if slhVerify(k.p, k.Public(), m, b) {
			t.Fatal("changed signature accepted", i)
		}
	}
	if slhVerify(k.p, k.Public(), []byte("hellp"), s) {
		t.Fatal("changed message accepted")
	}
}

// TestSlhOpenSSL checks verification against an unrelated implementation when
// an OpenSSL with SLH-DSA is present on the machine.
func TestSlhOpenSSL(t *testing.T) {
	ossl := os.Getenv("OPENSSL_SLH")
	if ossl == "" {
		t.Skip("OPENSSL_SLH is not set")
	}
	dir := t.TempDir()
	msg := filepath.Join(dir, "m")
	os.WriteFile(msg, []byte("a message from another implementation"), 0o600)
	run := func(a ...string) []byte {
		out, err := exec.Command(ossl, a...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v %s", a, err, out)
		}
		return out
	}
	for suite, alg := range map[string]string{"slh-dsa-shake-128s": "SLH-DSA-SHAKE-128s", "slh-dsa-shake-128f": "SLH-DSA-SHAKE-128f", "slh-dsa-shake-256s": "SLH-DSA-SHAKE-256s"} {
		key, pub, sig := filepath.Join(dir, suite+".key"), filepath.Join(dir, suite+".pub"), filepath.Join(dir, suite+".sig")
		run("genpkey", "-algorithm", alg, "-out", key)
		run("pkey", "-in", key, "-pubout", "-out", pub)
		run("pkeyutl", "-sign", "-inkey", key, "-in", msg, "-out", sig)
		pb, _ := os.ReadFile(pub)
		blk, _ := pem.Decode(pb)
		p := slhSuites[suite]
		pk := blk.Bytes[len(blk.Bytes)-2*p.n:]
		sb, _ := os.ReadFile(sig)
		mb, _ := os.ReadFile(msg)
		if !slhVerify(p, pk, mb, sb) {
			t.Fatalf("%s: signature by OpenSSL refused", suite)
		}
		sb[100] ^= 4
		if slhVerify(p, pk, mb, sb) {
			t.Fatalf("%s: changed signature accepted", suite)
		}
		// The other direction: OpenSSL accepts our signature for its own key.
		kb, _ := os.ReadFile(key)
		blk, _ = pem.Decode(kb)
		sk := blk.Bytes[len(blk.Bytes)-4*p.n:]
		k := NewSlhKey(suite, sk[:p.n], sk[p.n:2*p.n], sk[2*p.n:3*p.n])
		if !bytes.Equal(k.pkRoot, sk[3*p.n:]) {
			t.Fatalf("%s: other public root", suite)
		}
		os.WriteFile(sig, k.Sign(mb), 0o600)
		run("pkeyutl", "-verify", "-inkey", key, "-in", msg, "-sigfile", sig)
	}
}
