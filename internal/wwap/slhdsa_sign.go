package wwap

import (
	"encoding/binary"
	"sync"
)

// SlhKey is a private SLH-DSA key: SK.seed || SK.prf || PK.seed || PK.root.
type SlhKey struct {
	Suite  string
	p      slhParams
	skSeed []byte
	skPrf  []byte
	pkSeed []byte
	pkRoot []byte
}

func (c *slhCtx) prf(skSeed []byte, a *adrs) []byte { return c.t(a, skSeed) }

func (c *slhCtx) wotsPKGen(skSeed []byte, a *adrs) []byte {
	kp := binary.BigEndian.Uint32(a[20:])
	sk := *a
	sk.typ(adrWotsPRF)
	sk.keypair(kp)
	parts := make([][]byte, c.wlen())
	for i := range parts {
		sk.chain(uint32(i))
		x := c.prf(skSeed, &sk)
		a.chain(uint32(i))
		parts[i] = c.chainFrom(x, 0, slhW-1, a)
	}
	pk := *a
	pk.typ(adrWotsPK)
	pk.keypair(kp)
	return c.t(&pk, parts...)
}

func (c *slhCtx) wotsSign(m, skSeed []byte, a *adrs) []byte {
	kp := binary.BigEndian.Uint32(a[20:])
	sk := *a
	sk.typ(adrWotsPRF)
	sk.keypair(kp)
	var out []byte
	for i, d := range c.wotsDigits(m) {
		sk.chain(uint32(i))
		x := c.prf(skSeed, &sk)
		a.chain(uint32(i))
		out = append(out, c.chainFrom(x, 0, d, a)...)
	}
	return out
}

// treeLevels builds all levels of one XMSS tree, leaves first.
func (c *slhCtx) treeLevels(skSeed []byte, layer int, tree uint64) [][][]byte {
	leaves := make([][]byte, 1<<c.hp)
	var wg sync.WaitGroup
	const workers = 8
	for w := 0; w < workers; w++ {
		wg.Go(func() {
			cc := newSlh(c.slhParams, c.pkSeed)
			for i := w; i < len(leaves); i += workers {
				var a adrs
				a.layer(layer)
				a.tree(tree)
				a.typ(adrWotsHash)
				a.keypair(uint32(i))
				leaves[i] = cc.wotsPKGen(skSeed, &a)
			}
		})
	}
	wg.Wait()
	var a adrs
	a.layer(layer)
	a.tree(tree)
	a.typ(adrTree)
	return c.levels(leaves, &a, 0)
}

func (c *slhCtx) levels(leaves [][]byte, a *adrs, offset uint32) [][][]byte {
	lv := [][][]byte{leaves}
	for z := uint32(1); len(lv[len(lv)-1]) > 1; z++ {
		prev := lv[len(lv)-1]
		cur := make([][]byte, len(prev)/2)
		a.chain(z)
		for i := range cur {
			a.hash(offset>>z + uint32(i))
			cur[i] = c.t(a, prev[2*i], prev[2*i+1])
		}
		lv = append(lv, cur)
	}
	return lv
}

// NewSlhKey is Algorithm 18, key generation from three seeds.
func NewSlhKey(suite string, skSeed, skPrf, pkSeed []byte) *SlhKey {
	p := slhSuites[suite]
	c := newSlh(p, pkSeed)
	lv := c.treeLevels(skSeed, p.d-1, 0)
	return &SlhKey{suite, p, skSeed, skPrf, pkSeed, lv[p.hp][0]}
}

// Public returns PK.seed || PK.root.
func (k *SlhKey) Public() []byte { return append(append([]byte{}, k.pkSeed...), k.pkRoot...) }

// Sign is the deterministic pure variant with an empty context.
func (k *SlhKey) Sign(msg []byte) []byte {
	c := newSlh(k.p, k.pkSeed)
	mp := append([]byte{0, 0}, msg...)
	c.x.Reset()
	c.x.Write(k.skPrf)
	c.x.Write(k.pkSeed)
	c.x.Write(mp)
	r := make([]byte, c.n)
	c.x.Read(r)
	sig := append([]byte{}, r...)
	md, tree, leaf := c.split(c.hmsg(r, k.pkRoot, mp))
	var a adrs
	a.tree(tree)
	a.typ(adrForsTree)
	a.keypair(leaf)
	ind := base2b(md, c.a, c.k)
	var fors []byte
	for i := 0; i < c.k; i++ {
		off := uint32(i) << c.a
		var sel []byte
		leaves := make([][]byte, 1<<c.a)
		for j := range leaves {
			sk := a
			sk.typ(adrForsPRF)
			sk.keypair(leaf)
			sk.hash(off + uint32(j))
			x := c.prf(k.skSeed, &sk)
			if uint32(j) == ind[i] {
				sel = x
			}
			a.chain(0)
			a.hash(off + uint32(j))
			leaves[j] = c.t(&a, x)
		}
		lv := c.levels(leaves, &a, off)
		fors = append(fors, sel...)
		for j := 0; j < c.a; j++ {
			fors = append(fors, lv[j][ind[i]>>j^1]...)
		}
	}
	sig = append(sig, fors...)
	var v adrs
	v.tree(tree)
	v.typ(adrForsTree)
	v.keypair(leaf)
	node := c.forsPKFromSig(fors, md, &v)
	for j := 0; j < c.d; j++ {
		var x adrs
		x.layer(j)
		x.tree(tree)
		x.typ(adrWotsHash)
		x.keypair(leaf)
		sig = append(sig, c.wotsSign(node, k.skSeed, &x)...)
		lv := c.treeLevels(k.skSeed, j, tree)
		for z := 0; z < c.hp; z++ {
			sig = append(sig, lv[z][leaf>>z^1]...)
		}
		node = lv[c.hp][0]
		leaf = uint32(tree & (1<<c.hp - 1))
		tree >>= c.hp
	}
	return sig
}
