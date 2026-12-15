package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/flynn/noise"
)

// faulty plugs an AEAD with a fault into the Noise library.
type faulty struct{ fault Fault }

func (f faulty) CipherName() string { return "ChaChaPoly" }
func (f faulty) Cipher(k [32]byte) noise.Cipher {
	return &noiseCipher{AEAD{key: k, fault: f.fault}}
}

type noiseCipher struct{ a AEAD }

// nonce is Noise's: 4 zero bytes and then the counter, little-endian.
func nonce(n uint64) []byte {
	b := make([]byte, 12)
	binary.LittleEndian.PutUint64(b[4:], n)
	return b
}

func (c *noiseCipher) Encrypt(out []byte, n uint64, ad, plaintext []byte) []byte {
	sealed, err := c.a.Seal(nonce(n), plaintext, ad)
	if err != nil {
		panic(err)
	}
	return append(out, sealed...)
}

func (c *noiseCipher) Decrypt(out []byte, n uint64, ad, ciphertext []byte) ([]byte, error) {
	pt, err := c.a.Open(nonce(n), ciphertext, ad)
	if err != nil {
		return nil, err
	}
	return append(out, pt...), nil
}

// A Peer says which ChaCha20-Poly1305 one end of a handshake runs.
type Peer struct {
	Fault     Fault
	Reference bool // the Noise library's own cipher, in place of ours
}

// Reference is a peer that runs the Noise library's own cipher.
var Reference = Peer{Reference: true}

// suite is Noise_*_25519_ChaChaPoly_SHA256 with the peer's cipher.
func (p Peer) suite() noise.CipherSuite {
	var c noise.CipherFunc = faulty{p.Fault}
	if p.Reference {
		c = noise.CipherChaChaPoly
	}
	return noise.NewCipherSuite(noise.DH25519, c, noise.HashSHA256)
}

// A party is one end of a handshake.
type party struct {
	hs     *noise.HandshakeState
	suite  noise.CipherSuite
	static noise.DHKey
	cs     [2]*noise.CipherState // after the handshake: initiator-to-responder, and back
}

// pair sets up an initiator and a responder for a pattern. In XK the
// initiator knows the responder's static key beforehand.
func pair(pattern noise.HandshakePattern, initiator, responder Peer, rng io.Reader) (ini, resp *party, err error) {
	ini, resp = &party{suite: initiator.suite()}, &party{suite: responder.suite()}
	if ini.static, err = ini.suite.GenerateKeypair(rng); err != nil {
		return nil, nil, err
	}
	if resp.static, err = resp.suite.GenerateKeypair(rng); err != nil {
		return nil, nil, err
	}
	icfg := noise.Config{CipherSuite: ini.suite, Random: rng, Pattern: pattern, Initiator: true, StaticKeypair: ini.static}
	rcfg := noise.Config{CipherSuite: resp.suite, Random: rng, Pattern: pattern, StaticKeypair: resp.static}
	if pattern.Name == "XK" {
		icfg.PeerStatic = resp.static.Public
	}
	if ini.hs, err = noise.NewHandshakeState(icfg); err != nil {
		return nil, nil, err
	}
	if resp.hs, err = noise.NewHandshakeState(rcfg); err != nil {
		return nil, nil, err
	}
	return ini, resp, nil
}

// The payloads of the three handshake messages. An attacker who knows the
// format turns "role=user" into "role=root" by flipping ciphertext bits.
var (
	payloads = [3][]byte{[]byte("hello"), []byte("welcome"), []byte("role=user")}
	forged   = []byte("role=root")
)

// handshake runs the three messages. tamper, if set, sees each one on the
// wire and may change it. It returns the payloads the receivers accepted.
func handshake(ini, resp *party, tamper func(i int, msg []byte) []byte) (got [3][]byte, err error) {
	for i := 0; i < 3; i++ {
		from, to := ini, resp
		if i == 1 {
			from, to = resp, ini
		}
		msg, c1, c2, err := from.hs.WriteMessage(nil, payloads[i])
		if err != nil {
			return got, fmt.Errorf("message %d: write: %w", i+1, err)
		}
		if tamper != nil {
			msg = tamper(i, msg)
		}
		p, d1, d2, err := to.hs.ReadMessage(nil, msg)
		if err != nil {
			return got, fmt.Errorf("message %d: %w", i+1, err)
		}
		got[i] = p
		from.cs, to.cs = [2]*noise.CipherState{c1, c2}, [2]*noise.CipherState{d1, d2}
	}
	return got, nil
}

// talk sends one transport message each way.
func talk(ini, resp *party) error {
	for dir, text := range [][]byte{[]byte("ping"), []byte("pong")} {
		from, to := ini, resp
		if dir == 1 {
			from, to = resp, ini
		}
		ct, err := from.cs[dir].Encrypt(nil, nil, text)
		if err != nil {
			return err
		}
		pt, err := to.cs[dir].Decrypt(nil, nil, ct)
		if err != nil {
			return fmt.Errorf("transport message %d: %w", dir+1, err)
		}
		if !bytes.Equal(pt, text) {
			return fmt.Errorf("transport message %d: wrong plaintext", dir+1)
		}
	}
	return nil
}

// Interop counts the sessions, out of n, that fail between two peers: a
// handshake and then a message each way. The peers swap roles every time.
func Interop(pattern noise.HandshakePattern, a, b Peer, n int, rng io.Reader) (failed int, first error) {
	for i := 0; i < n; i++ {
		if i%2 == 1 {
			a, b = b, a
		}
		ini, resp, err := pair(pattern, a, b, rng)
		if err == nil {
			_, err = handshake(ini, resp, nil)
		}
		if err == nil {
			err = talk(ini, resp)
		}
		if err != nil {
			failed++
			if first == nil {
				first = err
			}
		}
	}
	return failed, first
}

// flip turns the sealed "role=user" that ends msg into a sealed "role=root",
// leaving the tag as it was.
func flip(msg []byte) []byte {
	out := append([]byte(nil), msg...)
	at := len(out) - 16 - len(forged)
	for i := range forged {
		out[at+i] ^= payloads[2][i] ^ forged[i]
	}
	return out
}

// A Forgery is the outcome of trying to change a handshake payload in flight.
type Forgery struct {
	Tries    int    // forged messages sent
	Accepted bool   // whether one got through
	Payload  []byte // what the responder accepted, if so
}

// ForgeXX changes the payload of the third message of XX, the one that
// carries the initiator's identity. A failed read ends that handshake, so
// each try needs a new connection; up to max are made.
func ForgeXX(responder Peer, max int, rng io.Reader) (Forgery, error) {
	f := Forgery{}
	for f.Tries < max {
		ini, resp, err := pair(noise.HandshakeXX, Reference, responder, rng)
		if err != nil {
			return f, err
		}
		f.Tries++
		got, err := handshake(ini, resp, func(i int, msg []byte) []byte {
			if i == 2 {
				return flip(msg)
			}
			return msg
		})
		if err == nil && talk(ini, resp) == nil {
			f.Accepted, f.Payload = true, got[2]
			return f, nil
		}
	}
	return f, nil
}

// ForgeXK attacks the first message of XK, sent to a responder whose static
// key the initiator already knows. Nothing ties that message to a session, so
// the attacker can send it again and again: one captured message, and one
// guess at the tag's last byte per try.
func ForgeXK(responder Peer, rng io.Reader) (Forgery, error) {
	ini, resp, err := pair(noise.HandshakeXK, Reference, responder, rng)
	if err != nil {
		return Forgery{}, err
	}
	captured, _, _, err := ini.hs.WriteMessage(nil, payloads[2]) // "role=user" rides in message 1 here
	if err != nil {
		return Forgery{}, err
	}
	msg := flip(captured)
	f := Forgery{}
	for guess := 0; guess < 256; guess++ {
		msg[len(msg)-1] = byte(guess)
		// The responder starts over for every first message it gets.
		rh, err := noise.NewHandshakeState(noise.Config{CipherSuite: resp.suite, Random: rng, Pattern: noise.HandshakeXK, StaticKeypair: resp.static})
		if err != nil {
			return f, err
		}
		f.Tries++
		if p, _, _, err := rh.ReadMessage(nil, msg); err == nil {
			f.Accepted, f.Payload = true, p
			return f, nil
		}
	}
	return f, nil
}

// UnluckyMessage sets up an XX session from a correct initiator to the
// responder and sends one 32-byte transport message, valid in every way,
// whose ciphertext happens to hold ffffffff ffffffff at the start of its
// second block. It reports whether the responder accepted it.
//
// Ciphertext bytes are uniformly random, so real traffic meets this pattern
// by chance. Here the plaintext is picked to produce it, which needs the
// session's keystream: the demonstration cheats to get there at once.
func UnluckyMessage(responder Peer, rng io.Reader) (accepted bool, err error) {
	ini, resp, err := pair(noise.HandshakeXX, Reference, responder, rng)
	if err != nil {
		return false, err
	}
	if _, err := handshake(ini, resp, nil); err != nil {
		return false, fmt.Errorf("no session: %w", err)
	}
	send := ini.cs[0]
	// Sealing zeros gives the keystream. This uses the session key directly,
	// which is the cheat: a real sender cannot aim its ciphertext.
	sealed, err := (&AEAD{key: send.UnsafeKey()}).Seal(nonce(send.Nonce()), make([]byte, 32), nil)
	if err != nil {
		return false, err
	}
	ks := sealed[:32]
	want := append([]byte("an ordinary 32-b"), 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 'y', 't', 'e', ' ', 'n', 'o', 't', 'e')
	msg := make([]byte, 32)
	for i := range msg {
		msg[i] = ks[i] ^ want[i]
	}
	ct, err := send.Encrypt(nil, nil, msg)
	if err != nil {
		return false, err
	}
	if !bytes.Equal(ct[:32], want) {
		return false, fmt.Errorf("the ciphertext did not come out as planned")
	}
	_, err = resp.cs[0].Decrypt(nil, nil, ct)
	return err == nil, nil
}
