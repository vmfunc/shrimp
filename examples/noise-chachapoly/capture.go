package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"

	"golang.org/x/crypto/chacha20poly1305"
)

// A Vector is one test in Wycheproof's AEAD format.
type Vector struct {
	TcID    int      `json:"tcId"`
	Comment string   `json:"comment"`
	Flags   []string `json:"flags"`
	Key     string   `json:"key"`
	IV      string   `json:"iv"`
	AAD     string   `json:"aad"`
	Msg     string   `json:"msg"`
	CT      string   `json:"ct"`
	Tag     string   `json:"tag"`
	Result  string   `json:"result"`
}

// FinalSumFlag marks the vectors CraftFinalSum makes.
const FinalSumFlag = "FinalSumPoly1305"

// CraftFinalSum builds a valid ciphertext for which Poly1305's accumulator
// ends at v modulo 2^130 - 5, for a small v. Wycheproof's own vectors steer
// the sum before the last block; these steer the sum after it, which is the
// value the final reduction works on.
//
// With v = 0 an implementation that stops at a partial reduction holds
// exactly 2^130 - 5 there, not 0, and gets the tag wrong by 5.
func CraftFinalSum(key [32]byte, nonce, aad []byte, v int64) (*Vector, error) {
	a := &AEAD{key: key}
	c, otk, err := a.stream(nonce)
	if err != nil {
		return nil, err
	}
	r, s := polyKey(otk)
	rInv := new(big.Int).ModInverse(r, p1305)
	if rInv == nil {
		return nil, fmt.Errorf("this key and nonce give r = 0")
	}
	const size = 48 // three ciphertext blocks: fixed, searched, solved
	ks := make([]byte, size)
	c.XORKeyStream(ks, ks)

	mod := func(x *big.Int) *big.Int { return x.Mod(x, p1305) }
	step := func(acc *big.Int, block []byte) *big.Int {
		return mod(new(big.Int).Mul(new(big.Int).Add(acc, blockValue(block)), r))
	}
	ct := make([]byte, size)
	copy(ct, "final sum vector")
	lens := macData(aad, ct)
	lens = lens[len(lens)-16:]

	// The sum that must stand before the length block for the final one to be v.
	before := mod(new(big.Int).Sub(new(big.Int).Mul(big.NewInt(v), rInv), blockValue(lens)))
	// And the value of the third block that gets it there from a given sum.
	need := func(acc *big.Int) *big.Int {
		return mod(new(big.Int).Sub(new(big.Int).Mul(before, rInv), acc))
	}
	lo, hi := pow2(128), pow2(129) // a full block reads as 2^128 plus its bytes

	head := new(big.Int)
	for m := macData(aad, nil); len(m) > 16; m = m[16:] { // the padded aad
		head = step(head, m[:16])
	}
	head = step(head, ct[:16])
	for try := uint64(0); try < 1<<20; try++ {
		binary.LittleEndian.PutUint64(ct[16:], try)
		b3 := need(step(head, ct[16:32]))
		if b3.Cmp(lo) < 0 || b3.Cmp(hi) >= 0 {
			continue // not a value a 16-byte block can take; change block two
		}
		last := le16(b3.Sub(b3, lo))
		copy(ct[32:], last[:])

		tag := poly1305(otk, macData(aad, ct), Correct)
		if want := le16(new(big.Int).Add(big.NewInt(v), s)); tag != want {
			return nil, fmt.Errorf("crafted a sum other than %d", v)
		}
		msg := make([]byte, size)
		for i := range msg {
			msg[i] = ct[i] ^ ks[i]
		}
		// An independent implementation must agree that this is valid.
		ref, err := chacha20poly1305.New(key[:])
		if err != nil {
			return nil, err
		}
		if got, err := ref.Open(nil, nonce, append(append([]byte(nil), ct...), tag[:]...), aad); err != nil || !bytes.Equal(got, msg) {
			return nil, fmt.Errorf("golang.org/x/crypto rejects the crafted vector: %v", err)
		}
		return &Vector{
			Comment: fmt.Sprintf("Final sum of poly1305 is 0x%x modulo 2^130-5.", v),
			Flags:   []string{FinalSumFlag},
			Key:     hex.EncodeToString(key[:]), IV: hex.EncodeToString(nonce), AAD: hex.EncodeToString(aad),
			Msg: hex.EncodeToString(msg), CT: hex.EncodeToString(ct), Tag: hex.EncodeToString(tag[:]),
			Result: "valid",
		}, nil
	}
	return nil, fmt.Errorf("no ciphertext found for final sum %d", v)
}

// FinalSumVectors makes the vectors for final sums 0 to 4: the values whose
// partially reduced form can be 2^130 - 5 or more.
func FinalSumVectors() ([]Vector, error) {
	var out []Vector
	for v := int64(0); v < 5; v++ {
		var key [32]byte
		for i := range key {
			key[i] = byte(0x80 + i)
		}
		nonce := []byte{0, 0, 0, 0, 's', 'h', 'r', 'i', 'm', 'p', 0, byte(v)}
		vec, err := CraftFinalSum(key, nonce, []byte("wycheproof"), v)
		if err != nil {
			return nil, err
		}
		vec.TcID = int(v) + 1
		out = append(out, *vec)
	}
	return out, nil
}

// VectorFile wraps vectors as a Wycheproof test file.
func VectorFile(vectors []Vector) ([]byte, error) {
	type group struct {
		IvSize  int      `json:"ivSize"`
		KeySize int      `json:"keySize"`
		TagSize int      `json:"tagSize"`
		Type    string   `json:"type"`
		Tests   []Vector `json:"tests"`
	}
	type note struct {
		BugType     string `json:"bugType"`
		Description string `json:"description"`
		Effect      string `json:"effect"`
	}
	return json.MarshalIndent(struct {
		Algorithm     string          `json:"algorithm"`
		Schema        string          `json:"schema"`
		NumberOfTests int             `json:"numberOfTests"`
		Header        []string        `json:"header"`
		Notes         map[string]note `json:"notes"`
		TestGroups    []group         `json:"testGroups"`
	}{
		Algorithm: "CHACHA20-POLY1305", Schema: "aead_test_schema_v1.json", NumberOfTests: len(vectors),
		Header: []string{
			"Made by shrimp's noise-chachapoly example. Not part of Wycheproof.",
			"Valid ciphertexts whose Poly1305 accumulator ends at 0 to 4 modulo 2^130-5.",
		},
		Notes: map[string]note{FinalSumFlag: {
			BugType:     "EDGE_CASE",
			Description: "The ciphertext is chosen so that the Poly1305 accumulator, after the last block, is a small value modulo 2^130-5. An implementation that keeps the accumulator only partially reduced holds that value plus 2^130-5 and must subtract the modulus before adding s.",
			Effect:      "A missing or wrong final reduction gives a wrong tag: valid messages are rejected, and tags made by the implementation are rejected by others.",
		}},
		TestGroups: []group{{IvSize: 96, KeySize: 256, TagSize: 128, Type: "AeadTest", Tests: vectors}},
	}, "", "  ")
}
