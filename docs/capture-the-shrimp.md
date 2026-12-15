# Capture the Shrimp

**Status: a draft for the owner to decide on. Nothing here is running. No
money is held, promised or owed.**

A program in two tracks: a game about test vectors, and an ordinary bug bounty
for shrimp itself. Its rules borrow from two collections of agent skills,
[trailofbits/skills](https://github.com/trailofbits/skills) and
[plurigrid/asi](https://github.com/plurigrid/asi); what each rule borrows is
noted where it is used.

## The game

A **shrimp** is a fault: a small change to a correct cryptographic
implementation that makes it wrong for some input. A shrimp is **loose** while
every vector in the corpus passes it. It is **captured** by a vector on which
a correct implementation is right and the shrimp is wrong.

There are two ways to score.

- **Release** a shrimp: show a realistic fault that the whole corpus misses.
  That finds a gap in the vectors.
- **Capture** one: write the vector. That closes the gap, and the vector can
  be offered to Wycheproof.

This is the loop Trail of Bits' `vector-forge` skill describes, "surviving
mutants become new vectors", with people on both sides of it.

The starting tank is [`examples/noise-chachapoly`](../examples/noise-chachapoly):
ChaCha20-Poly1305 with five shrimps.

| shrimp | state |
|---|---|
| last-byte tag compare | captured by Wycheproof, 39 vectors |
| dropped carry | captured by Wycheproof, 109 vectors |
| edge carry | captured by Wycheproof, 109 vectors |
| no final reduction | loose in Wycheproof; captured by 5 vectors made here |
| late carry | **loose** |

The late carry is the first open capture. The example's README says what a
vector for it needs.

## What a claim is

Claims are judged by a program, not by opinion.

A **capture** is a file of vectors in Wycheproof's format. The judge checks
each vector against an independent implementation, then runs the shrimps:

```sh
cd examples/noise-chachapoly && go run . -judge my_vectors.json
```

A vector that is wrong about its own result is refused, since it would
"capture" everything. The first sound capture of a loose shrimp wins; this is
asi's `siegel-asi-interleave` rule, "first valid submission".

A **release** is a patch to the reference implementation. It must:

- be public, deterministic and small (a limit of about 20 changed lines);
- hold no secret constants: a fault that fires only for one magic key is a
  backdoor, not a bug class;
- pass the whole corpus;
- come with a **witness**, an input it gets wrong, shown to the judges or
  committed to by hash. Without one, a change that alters nothing could be
  released and never captured. The hash commitment with later reveal is from
  asi's `kolmogorov-codex-quest`.

Where a program cannot decide (is this patch realistic? is this vector a
duplicate of one already in?), two of three named judges decide. That is
asi's `vibesnipe` rule, "2/3 consensus = binding".

A claim can carry the `proof://` address of its directory, so that what was
judged is pinned byte for byte.

## The bounty for shrimp itself

Reports follow Trail of Bits' `vulnerability-triage-brocards`: a report names
the **attacker**, the **capability** they start with, the **action** and the
**harm**. A report is set aside when the capability it needs already equals
the harm, when the path cannot be reached in real use, or when the behaviour
is documented with its caveats. Severity is a CVSS v4.0 vector from a
calculator, never a number worked out by hand (`cvss-scoring`). Each claim is
restated, traced from source to sink, and given a verdict (`fp-check`).

**In scope:** the code of the latest release, where it crosses a line that
[SECURITY.md](../SECURITY.md) draws. Examples: a key that leaks, a file that
steers the terminal, a write outside a recording's directory, a proof that
verifies and should not.

**Out of scope:** what SECURITY.md already says (the privileged capture
container, tapes being code, `boxxy serve`, exports from strangers with rvbbit
loaded); `examples/`, which is broken on purpose; bugs in DuckDB, rvbbit, VHS
or bpftrace that shrimp does not make worse; and any bug the reporter put
there. asi's `the-fool` names that last one the cobra effect: pay for bugs
and people plant them. In the game planting is the point, but only in the
model cipher.

### Where the code stands

A review with the Trail of Bits skills (`audit-context-building`,
`sharp-edges`, `insecure-defaults`, `spec-to-code-compliance`, `fp-check`) on
2026-12-14 found the following. These are known and are not open for claims.

| finding | state |
|---|---|
| export key shown in error messages for some keys | fixed |
| `query --llm` forwarded the gateway key to the bridged server | fixed |
| escape sequences from vector files and exports reached the terminal | fixed |
| a link in a returned capture was followed for reads and writes | fixed |
| `verify` never returned on a proof claiming an absurd size | fixed |
| `proof://` did not cover every byte of a recording | fixed |
| app frame numbers differed between `prove` and `export` | fixed |
| a foreign export could run SQL that fetched URLs | narrowed; see SECURITY.md |
| paths typed unquoted into the recording shell | fixed |
| deeply nested JSON exhausted memory | fixed |
| a frame proof alone verifies against its own root | by design; `verify` now says so and takes a trusted address |
| the ebpf layer cannot say which process wrote | by design; documented |
| container images are taken by tag, not by digest | fixed: base images pinned by digest; packages installed inside them (apt, npm) are still fetched at build time |
| the instance label of a `vm://` address is not validated | fixed |

Not done in that review: semgrep, CodeQL, fuzzing, and anything that needs a
running container. Constant-time behaviour is not judged by vectors and would
need a track of its own.

## Funding

"Self-funding" has no definition in either skill collection. asi's
`able-markets` has it once, as a row in a table of bets: the sponsor of a
bounty bets, in a prediction market, that the bounty will be claimed, and the
winnings pay it. Three ways to read the word, in order of preference:

1. **A share of the pool.** A reward is a fixed share of whatever the pool
   holds when the claim is judged: say 10% for a capture, 5% for a release,
   5% to 25% for a vulnerability by severity. The pool can never owe more than
   it holds, so it needs no topping up and can start empty, with credit as the
   only reward until someone funds it. Sponsors and donations fill it.
2. **Stakes.** A release costs a stake; whoever captures it takes the stake;
   a shrimp that stays loose gets it back. No sponsor is needed. But this is a
   contest with an entry fee: prize and gambling law, custody and tax all
   apply, and it pays people to release faults that look catchable and are
   not.
3. **The bet.** As in asi's table. It needs a prediction market and real
   money wagered on the sponsor's own program. Not recommended.

asi's `levin-levity` scales a payout by how well a claim is verified. Here
that could mean more for a capture that arrives with a vector fit to send
upstream.

## Decisions before anything opens

- Whether to open either track at all.
- Who holds the money, and where: GitHub Sponsors, Open Collective, or no
  money and credit only.
- The terms: who may take part, in which countries, and under whose law.
- The three judges.
- The shares, and the size limit for a release.
- Whether the five new vectors are offered to Wycheproof first.
