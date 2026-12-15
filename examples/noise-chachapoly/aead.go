package main

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/big"

	"golang.org/x/crypto/chacha20"
)

// A Fault is one way to get ChaCha20-Poly1305 wrong.
type Fault int

const (
	// Correct follows RFC 8439.
	Correct Fault = iota
	// LastByte compares tags in a loop that overwrites its verdict on every
	// byte, so only the last byte of the tag decides.
	LastByte
	// DroppedCarry adds the two halves of Poly1305's final "+ s" separately
	// and loses the carry between them.
	DroppedCarry
	// EdgeCarry adds each block to the accumulator in 32-bit limbs and
	// detects a carry with "sum < a". That misses the carry when the block's
	// limb is ffffffff and a carry came in.
	EdgeCarry
	// LazyReduce never does Poly1305's final reduction modulo 2^130 - 5.
	LazyReduce
	// LateCarry makes EdgeCarry's mistake in the last step, the addition of
	// s: it misses a carry when a 32-bit limb of s is ffffffff and a carry
	// came in. s is half of the one-time key, which no message can steer.
	LateCarry
)

// Faults lists every variant, the correct one first.
var Faults = []Fault{Correct, LastByte, DroppedCarry, EdgeCarry, LazyReduce, LateCarry}

func (f Fault) String() string {
	return [...]string{"correct", "last-byte tag compare", "dropped carry", "edge carry", "no final reduction", "late carry"}[f]
}

// Describe says what the fault is, in a line.
func (f Fault) Describe() string {
	return [...]string{
		"RFC 8439, as written",
		"the tag comparison loop keeps only the verdict on the last byte",
		"the final addition of s loses the carry from the low 64 bits to the high",
		"adding a block misses a carry when a 32-bit limb of the block is ffffffff and a carry came in",
		"the accumulator is never reduced below 2^130 - 5 before the tag is taken",
		"adding s misses a carry when a 32-bit limb of s is ffffffff and a carry came in",
	}[f]
}

var errAuth = errors.New("chacha20poly1305: message authentication failed")

func pow2(n uint) *big.Int { return new(big.Int).Lsh(big.NewInt(1), n) }

var (
	p1305 = new(big.Int).Sub(pow2(130), big.NewInt(5))
	m130  = new(big.Int).Sub(pow2(130), big.NewInt(1))
	m64   = new(big.Int).Sub(pow2(64), big.NewInt(1))
)

// le reads a little-endian number.
func le(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i, v := range b {
		r[len(b)-1-i] = v
	}
	return new(big.Int).SetBytes(r)
}

// le16 writes the low 128 bits of n, little-endian.
func le16(n *big.Int) [16]byte {
	var out [16]byte
	b := n.Bytes() // big-endian
	for i := 0; i < 16 && i < len(b); i++ {
		out[i] = b[len(b)-1-i]
	}
	return out
}

// polyKey splits a one-time key into the clamped r and s.
func polyKey(key []byte) (r, s *big.Int) {
	rb := append([]byte(nil), key[:16]...)
	rb[3] &= 15
	rb[7] &= 15
	rb[11] &= 15
	rb[15] &= 15
	rb[4] &= 252
	rb[8] &= 252
	rb[12] &= 252
	return le(rb), le(key[16:32])
}

// blockValue is a block of up to 16 bytes as Poly1305 reads it: the bytes,
// little-endian, with a 1 bit above them.
func blockValue(b []byte) *big.Int {
	return le(append(append([]byte(nil), b...), 1))
}

// faultyAdd adds a and b in 32-bit limbs, with a carry detection that is
// wrong in one case: the b limb is ffffffff and a carry came in.
func faultyAdd(a, b *big.Int) *big.Int {
	const limbs = 5 // 160 bits; both operands are below 2^131
	mask := big.NewInt(0xffffffff)
	out := new(big.Int)
	var carry uint64
	for i := uint(0); i < limbs; i++ {
		x := new(big.Int).And(new(big.Int).Rsh(a, 32*i), mask).Uint64()
		y := new(big.Int).And(new(big.Int).Rsh(b, 32*i), mask).Uint64()
		sum := (x + y + carry) & 0xffffffff
		carry = 0
		if sum < x { // the bug: right only while no carry comes in
			carry = 1
		}
		out.Or(out, new(big.Int).Lsh(new(big.Int).SetUint64(sum), 32*i))
	}
	return out
}

// poly1305 computes the tag of msg under a 32-byte one-time key. It is
// written with big integers so that it reads like the definition.
func poly1305(key, msg []byte, f Fault) [16]byte {
	r, s := polyKey(key)
	acc := new(big.Int)
	for len(msg) > 0 {
		n := min(len(msg), 16)
		if f == EdgeCarry {
			acc = faultyAdd(acc, blockValue(msg[:n]))
		} else {
			acc.Add(acc, blockValue(msg[:n]))
		}
		acc.Mul(acc, r)
		if f == LazyReduce {
			// Fold the bits above 2^130 back in, times 5, and stop there:
			// the result is below 2^130 but can still be 2^130 - 5 or more.
			for acc.BitLen() > 130 {
				hi := new(big.Int).Rsh(acc, 130)
				acc.And(acc, m130)
				acc.Add(acc, hi.Mul(hi, big.NewInt(5)))
			}
		} else {
			acc.Mod(acc, p1305)
		}
		msg = msg[n:]
	}

	var sum *big.Int
	if f == LateCarry {
		sum = faultyAdd(acc, s)
	} else if f == DroppedCarry {
		lo := new(big.Int).Add(new(big.Int).And(acc, m64), new(big.Int).And(s, m64))
		hi := new(big.Int).Add(new(big.Int).Rsh(acc, 64), new(big.Int).Rsh(s, 64))
		sum = lo.And(lo, m64).Or(lo, hi.Lsh(hi, 64))
	} else {
		sum = new(big.Int).Add(acc, s)
	}
	return le16(sum)
}

// tagsEqual is the comparison under test.
func tagsEqual(a, b []byte, f Fault) bool {
	if f == LastByte {
		ok := false
		for i := range a {
			ok = a[i] == b[i] // the bug: "=" where "&&=" was meant
		}
		return ok
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// AEAD is ChaCha20-Poly1305 with one fault.
type AEAD struct {
	key   [32]byte
	fault Fault
}

// stream returns the cipher positioned after block 0, and the Poly1305
// one-time key that block 0 gave.
func (a *AEAD) stream(nonce []byte) (*chacha20.Cipher, []byte, error) {
	if len(nonce) != 12 {
		return nil, nil, errors.New("chacha20poly1305: the nonce must be 12 bytes")
	}
	c, err := chacha20.NewUnauthenticatedCipher(a.key[:], nonce)
	if err != nil {
		return nil, nil, err
	}
	otk := make([]byte, 64)
	c.XORKeyStream(otk, otk)
	return c, otk[:32], nil
}

// macData lays out what Poly1305 authenticates: the associated data and the
// ciphertext, each padded to 16 bytes, then both lengths.
func macData(ad, ct []byte) []byte {
	pad := func(n int) []byte { return make([]byte, (16-n%16)%16) }
	m := append(append([]byte(nil), ad...), pad(len(ad))...)
	m = append(append(m, ct...), pad(len(ct))...)
	m = binary.LittleEndian.AppendUint64(m, uint64(len(ad)))
	return binary.LittleEndian.AppendUint64(m, uint64(len(ct)))
}

// Seal returns the ciphertext followed by the tag.
func (a *AEAD) Seal(nonce, plaintext, ad []byte) ([]byte, error) {
	c, otk, err := a.stream(nonce)
	if err != nil {
		return nil, err
	}
	ct := make([]byte, len(plaintext))
	c.XORKeyStream(ct, plaintext)
	tag := poly1305(otk, macData(ad, ct), a.fault)
	return append(ct, tag[:]...), nil
}

// Open checks the tag and returns the plaintext.
func (a *AEAD) Open(nonce, sealed, ad []byte) ([]byte, error) {
	if len(sealed) < 16 {
		return nil, errAuth
	}
	c, otk, err := a.stream(nonce)
	if err != nil {
		return nil, err
	}
	ct, tag := sealed[:len(sealed)-16], sealed[len(sealed)-16:]
	want := poly1305(otk, macData(ad, ct), a.fault)
	if !tagsEqual(want[:], tag, a.fault) {
		return nil, errAuth
	}
	pt := make([]byte, len(ct))
	c.XORKeyStream(pt, ct)
	return pt, nil
}
