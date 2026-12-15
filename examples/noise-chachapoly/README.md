# What a ChaCha20-Poly1305 fault does to Noise

Noise_XX and Noise_XK, as most deployments run them, seal every handshake
payload and every transport message with ChaCha20-Poly1305. This example
plants five realistic faults in that cipher, runs Wycheproof's vectors against
each, and then runs real XX and XK handshakes on top of it to see what the
fault turns into.

```sh
cd examples/noise-chachapoly
go run . ~/src/wycheproof          # or set WYCHEPROOF_DIR
```

The handshakes come from [flynn/noise](https://github.com/flynn/noise), with
this example's cipher plugged in. The correct variant is checked against
`golang.org/x/crypto/chacha20poly1305` in the tests. Random numbers are seeded,
so every run prints the same figures.

## Results

Against Wycheproof at commit `c0cfeee` (2026-11-29), 325 vectors in
`chacha20_poly1305_test.json`:

| fault | Wycheproof | Noise XX and XK with a correct peer | forged handshake payloads |
|---|---|---|---|
| none | 0 fail | work | rejected |
| last-byte tag compare | 39 fail, all `ModifiedTag` | work | **accepted**: XX in 99 connections, XK in 41 replays |
| dropped carry | 109 fail, the known-answer test among them | **199 of 200 XX sessions fail**, 195 of 200 XK | rejected |
| edge carry | 109 fail, every one an `EdgeCase` vector | work, until a ciphertext holds `ffffffff` | rejected |
| no final reduction | **0 fail**; 5 new vectors catch it | work | rejected |
| late carry | **0 fail**; nothing here catches it | work | rejected |

### Last-byte tag compare: nothing looks wrong, and payloads can be forged

The comparison loop assigns its verdict on every byte, so only the last byte
of the tag counts. Sealing is untouched, so the peer interoperates with
everyone and every functional test passes. Wycheproof's `ModifiedTag` vectors
flip one tag bit at a time, and this cipher accepts the 39 that leave the last
byte alone.

In Noise an attacker on the wire flips ciphertext bits to turn the payload
`role=user` into `role=root`. The tag no longer matches, except in its last
byte one time in 256.

- **XX, message 3.** A failed read ends the handshake, so each try costs a
  connection. Here the 99th got through, and the session carried on normally.
- **XK, message 1.** The first message is not tied to a session, so one
  captured message can be replayed with each of the 256 last bytes. Here the
  41st was accepted.

### Dropped carry: fine alone, broken with everyone else

The final addition of `s` loses the carry between its two 64-bit halves, so
about half of all tags are wrong. Two peers with the same fault compute the
same wrong tags and never notice: 0 of 200 sessions fail between them. Against
a correct peer nearly every handshake dies at its first or second sealed
message. Wycheproof says so at once, starting with the known-answer test.

### Edge carry: only the edge-case vectors see it

Each block is added to the accumulator in 32-bit limbs, and a carry is
detected with `sum < a`. That is wrong in one case: the block's limb is
`ffffffff` and a carry came in. Wycheproof's 120 pseudorandom vectors and its
known-answer test all pass. All 109 failures are `EdgeCase` vectors, built to
put such values into the arithmetic.

In Noise, 200 sessions against a correct peer all work. Ciphertext bytes are
uniformly random, so the pattern turns up in about one sealed 16-byte block in
three billion, and the message that holds it is rejected: a handshake or a
session that dies for no visible reason. The example shows one such message.
It gets there at once by choosing the plaintext from the session's keystream,
which a real sender cannot do.

### No final reduction: the vectors miss it

The accumulator is kept below 2^130 but never brought below 2^130 - 5 before
the tag is taken. That matters only when the final sum is one of five values,
and none of Wycheproof's 325 vectors puts it there: their edge cases steer the
sum before the last block, not after it.

`CraftFinalSum` in `capture.go` builds valid ciphertexts whose final sum is 0
to 4. Each is checked against `golang.org/x/crypto` as it is made. All five
pass every other variant and fail this one. `-o` writes them as a Wycheproof
file:

```sh
go run . -o /tmp/cts ~/src/wycheproof
cp ~/src/wycheproof/testvectors_v1/chacha20_poly1305_test.json /tmp/cts/
shrimp /tmp/cts
```

In Noise this fault is out of reach: hitting it by chance takes about 2^128
messages, and aiming at it takes the Poly1305 key. It is a correctness bug
that only a crafted vector shows.

### Late carry: still loose

This is the edge carry's mistake made one step later, in the addition of `s`:
a carry is missed when a 32-bit limb of `s` is `ffffffff` and a carry came in.
`s` is half of the Poly1305 key, which comes out of ChaCha20 and which no
message can steer. Wycheproof's vectors with edge-case Poly1305 keys shape the
other half, `r`. None of the 325 catches this fault, and neither do the five
new ones.

A vector that catches it needs a nonce for which a limb of `s` is `ffffffff`.
That is a search over about 2^30 nonces, one ChaCha20 block each, and then a
ciphertext built as `CraftFinalSum` builds one so that a carry reaches that
limb. It has not been done here.

## Judging vectors

`-judge` takes a file in Wycheproof's AEAD format and says which faults it
catches. Every vector is first checked against `golang.org/x/crypto`: a vector
that is wrong about its own result would catch everything, so it is refused.

```sh
go run . -judge my_vectors.json
```

```text
5 vectors, each confirmed by golang.org/x/crypto

  correct                passes all
  last-byte tag compare  not caught
  dropped carry          not caught
  edge carry             not caught
  no final reduction     CAUGHT by tcId 1 2 3 4 5
  late carry             not caught
```

## Limits

- The cipher here is written with big integers to read like the definition. It
  is slow and not constant-time. Do not use it for anything.
- The faults are models of bug classes, not copies of any real library's bug.
- "Wycheproof misses it" is a statement about one file at one commit.
