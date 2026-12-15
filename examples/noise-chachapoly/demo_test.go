package main

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
)

// The correct variant must agree with an independent implementation, or
// nothing the faulty ones show means anything.
func TestCorrectAgreesWithXCrypto(t *testing.T) {
	for i := 0; i < 300; i++ {
		a := &AEAD{}
		rand.Read(a.key[:])
		nonce, ad, msg := make([]byte, 12), make([]byte, i%40), make([]byte, i)
		rand.Read(nonce)
		rand.Read(ad)
		rand.Read(msg)
		ref, _ := chacha20poly1305.New(a.key[:])
		want := ref.Seal(nil, nonce, msg, ad)
		got, err := a.Seal(nonce, msg, ad)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%d bytes: seal differs from x/crypto", i)
		}
		if pt, err := a.Open(nonce, want, ad); err != nil || !bytes.Equal(pt, msg) {
			t.Fatalf("%d bytes: cannot open what x/crypto sealed: %v", i, err)
		}
		want[len(want)-1] ^= 1
		if _, err := a.Open(nonce, want, ad); err == nil {
			t.Fatal("opened a ciphertext with a wrong tag")
		}
	}
}

func TestLastByteDecidesAlone(t *testing.T) {
	a := &AEAD{fault: LastByte}
	nonce := make([]byte, 12)
	sealed, _ := a.Seal(nonce, []byte("message"), nil)
	bad := append([]byte(nil), sealed...)
	for i := len(bad) - 16; i < len(bad)-1; i++ {
		bad[i] ^= 0xff // every tag byte but the last
	}
	if _, err := a.Open(nonce, bad, nil); err != nil {
		t.Fatal("the fault should accept a tag that is right only in its last byte")
	}
	bad[len(bad)-1] ^= 1
	if _, err := a.Open(nonce, bad, nil); err == nil {
		t.Fatal("a wrong last byte must still be rejected")
	}
}

func TestNewVectors(t *testing.T) {
	vs, err := FinalSumVectors() // each is checked against x/crypto as it is made
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 5 {
		t.Fatalf("%d vectors", len(vs))
	}
	for _, v := range vs {
		for _, f := range []Fault{Correct, LastByte, DroppedCarry, EdgeCarry, LateCarry} {
			if what := Check(v, f); what != "" && f == Correct {
				t.Errorf("tcId %d: the correct cipher %s", v.TcID, what)
			}
		}
		if Check(v, LazyReduce) == "" {
			t.Errorf("tcId %d does not catch the missing final reduction", v.TcID)
		}
	}
	b, err := VectorFile(vs)
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := RunJSON(b, LazyReduce); err != nil || rep.Tests != 5 || len(rep.Findings) != 5 {
		t.Fatalf("the vector file does not read back: %v %+v", err, rep)
	}
}

func TestNoise(t *testing.T) {
	for _, p := range []noise.HandshakePattern{noise.HandshakeXX, noise.HandshakeXK} {
		for _, f := range []Fault{Correct, LastByte, EdgeCarry, LazyReduce} {
			if n, err := Interop(p, Peer{Fault: f}, Reference, 20, rng(1)); n != 0 {
				t.Errorf("%s, %s: %d sessions fail against the reference: %v", p.Name, f, n, err)
			}
		}
		if n, _ := Interop(p, Peer{Fault: DroppedCarry}, Reference, 20, rng(1)); n < 15 {
			t.Errorf("%s: the dropped carry fails only %d of 20 sessions", p.Name, n)
		}
		if n, err := Interop(p, Peer{Fault: DroppedCarry}, Peer{Fault: DroppedCarry}, 20, rng(1)); n != 0 {
			t.Errorf("%s: two peers with the same fault should agree: %v", p.Name, err)
		}
	}
}

func TestForgery(t *testing.T) {
	xk, err := ForgeXK(Peer{Fault: LastByte}, rng(3))
	if err != nil || !xk.Accepted || string(xk.Payload) != "role=root" || xk.Tries > 256 {
		t.Fatalf("XK: %+v %v", xk, err)
	}
	xx, err := ForgeXX(Peer{Fault: LastByte}, 4000, rng(2))
	if err != nil || !xx.Accepted || string(xx.Payload) != "role=root" {
		t.Fatalf("XX: %+v %v", xx, err)
	}
	for _, p := range []Peer{{Fault: Correct}, Reference, {Fault: EdgeCarry}} {
		if f, err := ForgeXK(p, rng(3)); err != nil || f.Accepted {
			t.Errorf("XK forgery accepted by %+v: %v", p, err)
		}
		if f, err := ForgeXX(p, 300, rng(2)); err != nil || f.Accepted {
			t.Errorf("XX forgery accepted by %+v: %v", p, err)
		}
	}
}

func TestUnluckyMessage(t *testing.T) {
	for _, c := range []struct {
		peer Peer
		want bool
	}{{Peer{Fault: Correct}, true}, {Reference, true}, {Peer{Fault: EdgeCarry}, false}} {
		got, err := UnluckyMessage(c.peer, rng(4))
		if err != nil || got != c.want {
			t.Errorf("%+v: accepted=%v, want %v (%v)", c.peer, got, c.want, err)
		}
	}
}

// With a Wycheproof checkout at hand, pin what the vectors catch.
func TestWycheproof(t *testing.T) {
	path, err := findVectors("")
	if err != nil {
		t.Skip("no Wycheproof checkout: set WYCHEPROOF_DIR")
	}
	for _, c := range []struct {
		fault       Fault
		fails       bool
		onlyFlags   []string // every finding has one of these flags, if set
		neverRandom bool
	}{
		{Correct, false, nil, true},
		{LastByte, true, []string{"ModifiedTag"}, true},
		{DroppedCarry, true, nil, false},
		{EdgeCarry, true, []string{"EdgeCaseCiphertext", "EdgeCasePoly1305", "EdgeCasePolyKey", "EdgeCaseTag"}, true},
		{LazyReduce, false, nil, true},
		{LateCarry, false, nil, true}, // nothing catches this one yet
	} {
		rep, err := RunFile(path, c.fault)
		if err != nil {
			t.Fatal(err)
		}
		if (len(rep.Findings) > 0) != c.fails {
			t.Errorf("%s: %d findings", c.fault, len(rep.Findings))
		}
		for _, f := range rep.Findings {
			ok := len(c.onlyFlags) == 0
			for _, flag := range c.onlyFlags {
				ok = ok || f.Flag == flag
			}
			if !ok || (c.neverRandom && (f.Flag == "Pseudorandom" || f.Flag == "Ktv")) {
				t.Errorf("%s: unexpected finding under %s (tcId %d)", c.fault, f.Flag, f.TcID)
			}
		}
	}
}

// The late carry is a real fault: it gives a wrong sum exactly when a limb
// of the second operand is ffffffff and a carry comes in.
func TestLateCarryIsAFault(t *testing.T) {
	a := new(big.Int).SetUint64(0xffffffff)                                // the low limb overflows as soon as 1 is added
	s := new(big.Int).SetBytes([]byte{0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1}) // limbs: 1, then ffffffff
	want := new(big.Int).Add(a, s)
	if got := faultyAdd(a, s); got.Cmp(want) == 0 {
		t.Fatal("the faulty adder got the edge case right")
	}
	if got := faultyAdd(big.NewInt(12345), big.NewInt(67890)); got.Int64() != 80235 {
		t.Fatalf("the faulty adder is wrong on an ordinary sum: %v", got)
	}
}

func TestJudge(t *testing.T) {
	vs, err := FinalSumVectors()
	if err != nil {
		t.Fatal(err)
	}
	write := func(vs []Vector) string {
		b, err := VectorFile(vs)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "v.json")
		os.WriteFile(p, b, 0o644)
		return p
	}
	if !Judge(write(vs)) {
		t.Error("sound vectors were refused")
	}
	// A vector that lies about its result would catch every fault: refuse it.
	lie := append([]Vector(nil), vs...)
	lie[0].Result = "invalid"
	if Judge(write(lie)) {
		t.Error("a valid ciphertext marked invalid was accepted")
	}
	bad := append([]Vector(nil), vs...)
	bad[1].Tag = "00" + bad[1].Tag[2:]
	if Judge(write(bad)) {
		t.Error("a vector with a wrong tag, marked valid, was accepted")
	}
	if Judge(write(nil)) || Judge(filepath.Join(t.TempDir(), "missing.json")) {
		t.Error("an empty or missing file was accepted")
	}
}
