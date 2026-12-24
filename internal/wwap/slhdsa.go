package wwap

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
)

// SLH-DSA with SHAKE, FIPS 205. Pure mode with an empty context.

type slhParams struct {
	n, h, d, hp, a, k, m int
}

const (
	slhW    = 16
	slhLgW  = 4
	slhLen2 = 3
)

var slhSuites = map[string]slhParams{
	"slh-dsa-shake-128s": {16, 63, 7, 9, 12, 14, 30},
	"slh-dsa-shake-128f": {16, 66, 22, 3, 6, 33, 34},
	"slh-dsa-shake-256s": {32, 64, 8, 8, 14, 22, 47},
	"slh-dsa-shake-256f": {32, 68, 17, 4, 9, 35, 49},
}

func (p slhParams) wlen() int   { return 2*p.n + slhLen2 }
func (p slhParams) sigLen() int { return (1 + p.k*(1+p.a) + p.h + p.d*p.wlen()) * p.n }

type adrs [32]byte

const (
	adrWotsHash  = 0
	adrWotsPK    = 1
	adrTree      = 2
	adrForsTree  = 3
	adrForsRoots = 4
	adrWotsPRF   = 5
	adrForsPRF   = 6
)

func (a *adrs) layer(v int) { binary.BigEndian.PutUint32(a[0:], uint32(v)) }
func (a *adrs) tree(v uint64) {
	binary.BigEndian.PutUint32(a[4:], 0)
	binary.BigEndian.PutUint64(a[8:], v)
}
func (a *adrs) typ(v int) {
	binary.BigEndian.PutUint32(a[16:], uint32(v))
	clear(a[20:])
}
func (a *adrs) keypair(v uint32) { binary.BigEndian.PutUint32(a[20:], v) }
func (a *adrs) chain(v uint32)   { binary.BigEndian.PutUint32(a[24:], v) } // also tree height
func (a *adrs) hash(v uint32)    { binary.BigEndian.PutUint32(a[28:], v) } // also tree index

type slhCtx struct {
	slhParams
	pkSeed []byte
	x      *sha3.SHAKE
}

func newSlh(p slhParams, pkSeed []byte) *slhCtx {
	return &slhCtx{slhParams: p, pkSeed: pkSeed, x: sha3.NewSHAKE256()}
}

// t is F, H and T_l: SHAKE256(PK.seed || ADRS || M, 8n).
func (c *slhCtx) t(a *adrs, parts ...[]byte) []byte {
	c.x.Reset()
	c.x.Write(c.pkSeed)
	c.x.Write(a[:])
	for _, p := range parts {
		c.x.Write(p)
	}
	out := make([]byte, c.n)
	c.x.Read(out)
	return out
}

func (c *slhCtx) hmsg(r, pkRoot, msg []byte) []byte {
	c.x.Reset()
	c.x.Write(r)
	c.x.Write(c.pkSeed)
	c.x.Write(pkRoot)
	c.x.Write(msg)
	out := make([]byte, c.m)
	c.x.Read(out)
	return out
}

func base2b(x []byte, b, outLen int) []uint32 {
	out := make([]uint32, outLen)
	in, bits, total := 0, 0, uint32(0)
	for i := range out {
		for bits < b {
			total = total<<8 | uint32(x[in])
			in++
			bits += 8
		}
		bits -= b
		out[i] = total >> bits & (1<<b - 1)
	}
	return out
}

func (c *slhCtx) wotsDigits(m []byte) []uint32 {
	msg := base2b(m, slhLgW, 2*c.n)
	sum := uint32(0)
	for _, v := range msg {
		sum += slhW - 1 - v
	}
	sum <<= 4 // (8 - (len2*lgw mod 8)) mod 8
	return append(msg, base2b([]byte{byte(sum >> 8), byte(sum)}, slhLgW, slhLen2)...)
}

func (c *slhCtx) chainFrom(x []byte, i, s uint32, a *adrs) []byte {
	for j := i; j < i+s; j++ {
		a.hash(j)
		x = c.t(a, x)
	}
	return x
}

func (c *slhCtx) wotsPKFromSig(sig, m []byte, a *adrs) []byte {
	d := c.wotsDigits(m)
	parts := make([][]byte, c.wlen())
	for i := range parts {
		a.chain(uint32(i))
		parts[i] = c.chainFrom(sig[i*c.n:(i+1)*c.n], d[i], slhW-1-d[i], a)
	}
	pk := *a
	kp := binary.BigEndian.Uint32(a[20:])
	pk.typ(adrWotsPK)
	pk.keypair(kp)
	return c.t(&pk, parts...)
}

func (c *slhCtx) xmssPKFromSig(idx uint32, sig, m []byte, a *adrs) []byte {
	a.typ(adrWotsHash)
	a.keypair(idx)
	node := c.wotsPKFromSig(sig[:c.wlen()*c.n], m, a)
	auth := sig[c.wlen()*c.n:]
	a.typ(adrTree)
	ti := idx
	for k := 0; k < c.hp; k++ {
		a.chain(uint32(k + 1))
		s := auth[k*c.n : (k+1)*c.n]
		odd := ti&1 == 1
		ti >>= 1
		a.hash(ti)
		if odd {
			node = c.t(a, s, node)
		} else {
			node = c.t(a, node, s)
		}
	}
	return node
}

func (c *slhCtx) forsPKFromSig(sig, md []byte, a *adrs) []byte {
	ind := base2b(md, c.a, c.k)
	roots := make([][]byte, c.k)
	for i := 0; i < c.k; i++ {
		s := sig[i*(c.a+1)*c.n:]
		a.chain(0)
		ti := uint32(i)<<c.a + ind[i]
		a.hash(ti)
		node := c.t(a, s[:c.n])
		for j := 0; j < c.a; j++ {
			auth := s[(j+1)*c.n : (j+2)*c.n]
			a.chain(uint32(j + 1))
			odd := ti&1 == 1
			ti >>= 1
			a.hash(ti)
			if odd {
				node = c.t(a, auth, node)
			} else {
				node = c.t(a, node, auth)
			}
		}
		roots[i] = node
	}
	pk := *a
	kp := binary.BigEndian.Uint32(a[20:])
	pk.typ(adrForsRoots)
	pk.keypair(kp)
	return c.t(&pk, roots...)
}

// split divides the message digest into md, the tree index and the leaf index.
func (c *slhCtx) split(digest []byte) (md []byte, tree uint64, leaf uint32) {
	n1 := (c.k*c.a + 7) / 8
	tb := c.h - c.h/c.d
	n2 := (tb + 7) / 8
	n3 := (c.h/c.d + 7) / 8
	md = digest[:n1]
	for _, b := range digest[n1 : n1+n2] {
		tree = tree<<8 | uint64(b)
	}
	if tb < 64 {
		tree &= 1<<tb - 1
	}
	for _, b := range digest[n1+n2 : n1+n2+n3] {
		leaf = leaf<<8 | uint32(b)
	}
	leaf &= 1<<(c.h/c.d) - 1
	return
}

// slhVerify is Algorithm 24 with an empty context: M' = 0x00 || 0x00 || M.
func slhVerify(p slhParams, pk, msg, sig []byte) bool {
	if len(pk) != 2*p.n || len(sig) != p.sigLen() {
		return false
	}
	c := newSlh(p, pk[:p.n])
	root := pk[p.n:]
	mp := append([]byte{0, 0}, msg...)
	r, rest := sig[:p.n], sig[p.n:]
	forsLen := p.k * (1 + p.a) * p.n
	fors, ht := rest[:forsLen], rest[forsLen:]
	md, tree, leaf := c.split(c.hmsg(r, root, mp))
	var a adrs
	a.tree(tree)
	a.typ(adrForsTree)
	a.keypair(leaf)
	node := c.forsPKFromSig(fors, md, &a)
	xl := (p.wlen() + p.hp) * p.n
	for j := 0; j < p.d; j++ {
		var x adrs
		x.layer(j)
		x.tree(tree)
		node = c.xmssPKFromSig(leaf, ht[j*xl:(j+1)*xl], node, &x)
		leaf = uint32(tree & (1<<p.hp - 1))
		tree >>= p.hp
	}
	return subtle.ConstantTimeCompare(node, root) == 1
}
