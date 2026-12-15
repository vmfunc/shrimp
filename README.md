# shrimp

shrimp is a terminal browser for [Wycheproof](https://github.com/C2SP/wycheproof),
the community-maintained test vectors for cryptographic libraries.

Pick a file such as `ecdsa_secp256r1_sha256`, step through its tests, and see
for each one:

- the result a correct implementation must give
- what each of its flags guards against, with bug type, effect and CVEs
- its inputs, decoded where they are printable

Beyond browsing, shrimp can:

- **record** a session of itself at three depths: the screens it drew, the
  frames a terminal rendered, and every byte the kernel carried to the
  terminal, captured with eBPF
- **export** the vectors and recordings to an encrypted DuckDB file
- **query** that file with SQL, including the semantic operators of the
  [rvbbit](https://github.com/ryrobes/rvbbitduck) DuckDB extension. These can
  run on a local model, so they cost nothing.

```text
 shrimp  359 files · 145,424 tests  ✓ 94,498  ✗ 44,188  ~ 6,738
╭─ files 2/359 · /ecdsa secp256r1 sha256 ─╮╭─ ecdsa_secp256r1_sha256 · ECDSA · 64/484 · flag InvalidSignature ─╮
│ ecdsa_secp256r1_sha256_p1363        262 ││ 168 ✗ Signature with special case values r=0 and s=0  InvalidSignature │
│ ecdsa_secp256r1_sha256              484 ││ 169 ✗ Signature with special case values r=0 and s=1  InvalidSignature │
│                                         │╰────────────────────────────────────────────────────────────────────╯
│                                         │╭─ tcId 168 · lines 1–14 of 48 ──────────────────────────────────────╮
│                                         ││ flags                                                              │
│                                         ││   InvalidSignature  AUTH_BYPASS                                    │
│                                         ││     The signature contains special case values such as r=0 and     │
│                                         ││     s=0. Buggy implementations may accept such values, if the      │
│                                         ││     implementation does not check boundaries and computes s^(-1)   │
│                                         ││     == 0.                                                          │
│                                         ││     CVE-2022-21449 CVE-2021-43572 CVE-2022-24884                   │
│                                         ││ test                                                               │
│                                         ││   msg  313233343030  6 bytes · "123400"                            │
│                                         ││   sig  3006020100020100  8 bytes                                   │
╰─────────────────────────────────────────╯╰────────────────────────────────────────────────────────────────────╯
```

![The help screen and its tank](docs/shrimp.gif)

## Install

Prebuilt archives for Linux, macOS and Windows are on the
[releases page](https://github.com/vmfunc/shrimp/releases). From source, with
Go 1.26 or later and a C compiler (DuckDB is linked in through cgo):

```sh
go install github.com/vmfunc/shrimp@latest
```

Without a C compiler, build without DuckDB. Browsing and recording work;
`export` and `query` do not:

```sh
CGO_ENABLED=0 go install -tags nostore github.com/vmfunc/shrimp@latest
```

## Browse

```sh
shrimp                     # first run: clones the vectors into your user cache directory
shrimp ~/src/wycheproof    # or point it at a checkout
```

shrimp looks for the vectors in this order:

1. the directory given
2. `$WYCHEPROOF_DIR`
3. `./wycheproof` or `../wycheproof`
4. its cached clone

`shrimp --update` pulls the latest vectors first.

| key | |
|---|---|
| `tab` `h` `l` | move between the files, tests and detail panes |
| `j` `k` `ctrl+d` `ctrl+u` `g` `G` | move, page, jump |
| `/` | filter as you type. Files match on name, algorithm, schema, group type, flag, bug type or CVE. Tests match on tcId, comment, result, flag or any field value, hex included |
| `v` `i` `a` | hide or show valid, invalid or acceptable tests |
| `f` | choose one flag to filter by, with its note |
| `esc` | clear the focused list's filters |
| `y` `Y` | copy the test as JSON, or the file's path (OSC 52) |
| `?` | help |

Below 90 columns only the focused pane is shown.

The help screen has a tank with a shrimp in it, the same tank shows for a
moment at startup, a pane's title shimmers when it gets the focus, and status
messages glint. Nothing animates unless something is moving, and a key never
waits for an animation. `SHRIMP_MOTION=off` turns all of it off.

Vector files can hold any bytes. Whatever they contain, the only control
sequences shrimp passes to your terminal are colour and style.

## Record

```sh
shrimp record                          # this machine: needs vhs
shrimp record --on vm://colima --ebpf  # a Linux VM: all three layers
```

| layer | what it holds | needs |
|---|---|---|
| `app` | each screen shrimp drew, as text, with its state (file, test, focus) | nothing |
| `vhs` | each frame a terminal rendered, as PNG | [VHS](https://github.com/charmbracelet/vhs) |
| `ebpf` | each `write(2)` to the terminal, byte for byte, from `tracepoint:syscalls:sys_enter_write` | Linux, docker, a privileged container |

On a VM, `record` builds a capture image there: shrimp, VHS, and bpftrace. It
plays a tape (a short tour by default, or your own with `--tape`) and copies
the layers back into `recordings/<id>/`. App and ebpf frames share a clock, so
a kernel write can be matched to the screen it drew.

A release builds the capture image from the published module at its own
version. A build from source must point at its checkout: `--src .`.

### vm:// addresses

Every machine, recording, layer and frame has an address. A shorter address
names everything under it.

```text
vm://<host>[/<recording>[/<layer>[/<seq>]]]

host   [<instance>.]<driver>, most specific label first, as in DNS
       vm://local                  this machine
       vm://colima                 the default colima profile
       vm://build.colima           colima profile "build"
       vm://desktop-linux.docker   a docker context
       vm://lab.example.com.ssh    a Linux host with docker, over ssh
       vm://capture.boxxy          guest "capture" of a boxxy serve
layer  app | vhs | ebpf
seq    frame index within the layer, from 0
```

[boxxy](https://github.com/bmorphism/boxxy) guests are managed through boxxy's
remote API, `boxxy serve`:

1. `record` checks the guest's state there and starts it if needed.
2. If boxxy has no guest by that name, `--boxxy-guest` sends forms that
   define one.
3. The capture runs with docker over ssh to the guest (`--guest-ssh`,
   default `192.168.64.2`).

## Proofs

Every recording has a `proof://` address: the root of a Merkle tree over its
manifest, every frame of every layer, and every other file in its directory.
`record` prints it. Change one byte of the recording and the address changes.

```sh
shrimp prove vm://colima/20261215t073853-5564
# proof://90c2d56a92ddb2d8896ca07af500bf2557f4186c6b17af0b15345faafd58024e

shrimp verify proof://90c2d56a…024e vm://colima/20261215t073853-5564
```

A frame has one too, `proof://<root>/<layer>/<seq>`, with the same layer and
number as its `vm://` address. `prove` on a frame writes a small JSON proof
that the frame belongs to the recording. `verify` checks that file alone,
without the recording, and checks the frame's own file against it if you pass
one:

```sh
shrimp prove vm://colima/20261215t073853-5564/vhs/86 > frame.json
shrimp verify frame.json frame-text-00087.png
```

The leaves are `manifest.json`, each line of `app.jsonl`, each text frame, each
cursor frame, each `W` line of `ebpf.txt`, and then every other file in the
recording's directory, whole: the GIF, the tape, and `app.jsonl` and `ebpf.txt`
again. So every byte of the directory is under the root, and a file added to it
changes the address. A leaf is one whole file or one whole line, so the
`sha256` in a frame proof is what `sha256sum` prints for it. VHS numbers its
files from 1 and addresses count from 0: `vhs/86` is `frame-text-00087.png`.
Leaves without a `vm://` address are named with `--leaf`: `cursor/86`,
`manifest`, `file/session.gif`.

A frame proof names its own root, so `verify frame.json` alone shows only that
the file is consistent. Add the `proof://` address you trust to check against
it:

```sh
shrimp verify frame.json frame-text-00087.png proof://90c2d56a…024e
```

The tree is the one of RFC 6962, with each leaf's name hashed in, and the root
also commits to the number of leaves.

A `proof://` address pins what was recorded. It does not show that the
recording is honest: whoever made it could have recorded anything.

## Export and query

```sh
export SHRIMP_DB_KEY=...          # or --key-file, or type it when asked
shrimp export -o shrimp.duckdb
```

The export is a DuckDB file encrypted with AES-256-GCM. The key is never
taken as a command-line argument.

| tables | |
|---|---|
| `files` `notes` `test_groups` `tests` | the vectors. Test inputs are JSON, so `fields->>'sig'` works |
| `recordings` `frames` | every recorded frame of every layer, keyed by its vm:// address |
| `findings` | one row per test and flag, with the flag's note |
| `cves` | one row per CVE, file and flag |
| `test_docs` | one paragraph of prose per test, for semantic operators |
| `screens` | the app layer, in order |

```sh
shrimp query shrimp.duckdb "SELECT flag, bug_type, count(*) FROM findings GROUP BY ALL ORDER BY 3 DESC LIMIT 5"
shrimp query shrimp.duckdb vm://colima/<id>/ebpf/3
shrimp query shrimp.duckdb vm://colima/<id>/vhs/120 --png frame.png

# which screen each kernel write carried
shrimp query shrimp.duckdb "SELECT e.seq, a.seq AS screen, a.file, a.tc_id, e.bytes_asked
  FROM frames e ASOF JOIN frames a ON a.recording = e.recording AND a.layer = 'app' AND e.t_ns >= a.t_ns
  WHERE e.layer = 'ebpf' ORDER BY e.seq"

# semantic SQL, through rvbbit
shrimp query shrimp.duckdb --llm http://127.0.0.1:11434/v1 --model qwen3.8:27b \
  "SELECT tc_id, comment FROM test_docs JOIN tests USING (file, tc_id)
   WHERE file = 'ecdsa_secp256r1_sha256' AND tc_id < 200
     AND doc MEANS 'an attacker could forge a signature without the private key'"
```

`query` loads rvbbit and turns on its grammar (`MEANS`, `ABOUT`,
`SEMANTIC CASE`, …). The flags choose where its model calls go:

| flags | model calls go to |
|---|---|
| none | OpenRouter, with `$OPENROUTER_API_KEY` |
| `--llm <url> --model <name>` | any OpenAI-compatible server, such as ollama or llama.cpp |
| `--mock` | nowhere: answered in-process, for trying queries |
| `--no-rvbbit` | plain DuckDB |

With `--llm`, shrimp runs a loopback bridge in front of the server. It maps
rvbbit's requests onto the server, and translates rvbbit's request to turn
reasoning off into the switch ollama reads. Without that, thinking models
answer with nothing. Decisions (`rvbbit.truth`, `choose`, trees) need a
gateway that serves `/api/alpha/decisions`, which local servers do not.

The bridge does not pass on the gateway key that rvbbit puts on its requests.
If the server wants a key of its own, set `SHRIMP_LLM_KEY`.

### Local models on a VM

```sh
shrimp llm up --on vm://colima --model qwen2.5:0.5b   # ollama on the VM, published at 127.0.0.1:11435
shrimp llm opencode --on vm://colima -- run "what does the InvalidSignature flag test?"
```

`llm opencode` runs [opencode](https://opencode.ai), the npm package
`opencode-ai`, on the VM, configured to use only that model.

## Examples

[`examples/noise-chachapoly`](examples/noise-chachapoly) plants five faults in
ChaCha20-Poly1305, runs Wycheproof's vectors against each, and then runs
Noise_XX and Noise_XK handshakes on top to show what each fault becomes: forged
handshake payloads, sessions that fail against every correct peer, or a rare
dropped message. Two faults pass all 325 of Wycheproof's vectors. The example
crafts five new vectors that catch one of them; the other is still loose.
[Capture the Shrimp](docs/capture-the-shrimp.md) is a draft of a program built
on that: find faults the vectors miss, and write the vectors that catch them.

## Network and privacy

shrimp sends no telemetry. It touches the network only when you ask it to:

- **First run:** cloning the vectors, or `--update` to pull them.
- **`query`:** installing rvbbit from DuckDB's community extension repository,
  then rvbbit's model calls to OpenRouter, unless you pass `--llm`, `--mock`
  or `--no-rvbbit`.
- **`record` and `llm`:** pulling and building images on the machine you name.

See [SECURITY.md](SECURITY.md) for what `--ebpf`, `boxxy serve` and the
export key involve.

## Development

```sh
go test ./...
go vet ./... && go vet -tags nostore ./...
WYCHEPROOF_DIR=~/src/wycheproof go test ./internal/ui -run RealScreens -v   # every real file stays in bounds
```

```text
main.go, cmd_*.go   commands
internal/vectors    reading, indexing and filtering vector files
internal/ui         the Bubble Tea interface; SHRIMP_TRACE writes the app layer
internal/vmaddr     vm:// addresses
internal/record     capture orchestration; vm/ holds the capture image
internal/boxxy      client for boxxy's remote API
internal/store      the encrypted DuckDB export and queries (left out by -tags nostore)
internal/llm        local-model bridge for rvbbit; ollama and opencode on a VM
internal/proof      proof:// addresses: the Merkle tree over a recording
internal/term       keeps escape sequences from files away from the terminal
internal/safefile   reads recordings without following links
examples/           a module of its own; see Examples
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

shrimp is licensed under the [Apache License 2.0](LICENSE).

The Wycheproof vectors are not part of this repository. shrimp fetches them
from [C2SP/wycheproof](https://github.com/C2SP/wycheproof), and they are
covered by that project's license. An export contains them.

shrimp is an independent project. It is not affiliated with C2SP, Google, or
the authors of the tools it uses.
