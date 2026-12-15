# Changelog

## [Unreleased]

### Security

- The base images of the capture and opencode images are pinned by digest.
- The instance part of a vm:// address is now held to a plain name, so it
  cannot be read as an option by docker, colima or ssh.
- The export key could appear in an error message when it held a backslash,
  a control character or a non-ASCII character. Keys are now passed in a form
  that is never parsed or echoed, and any bytes work as a key. A key with a
  backslash escape in it, such as `a\x41`, used to be read as the bytes the
  escape stood for; an export made that way opens with those bytes (`aA`).
- `query --llm` forwarded the OpenRouter key from the environment to the
  server it bridges to. It no longer forwards credentials. `SHRIMP_LLM_KEY`
  gives the server a key of its own.
- Escape sequences in vector files reached the terminal from the browser, and
  those in an export from `query`. The browser now passes only colour and
  style; `query` prints cell text with none.
- A link in a recording was followed: one named `manifest.json` in what a
  capture returned could make shrimp overwrite the file it pointed to. Links
  are removed from captures and refused by `export` and `prove`.
- `query` on an export from someone else could run SQL of theirs that fetched
  URLs. Extensions are no longer loaded on demand, and `--no-rvbbit` allows no
  access outside the export.
- Paths with spaces or shell characters were typed into the recording shell
  unquoted by `record --on vm://local`.
- A small vector file of deeply nested brackets could exhaust memory. Nesting
  is limited to 64 levels.

### Added

- `proof://` addresses: `shrimp prove` gives a recording the root of a Merkle
  tree over every file in it, and a standalone proof for one frame; `shrimp
  verify` checks both. `record` prints the address.
- `examples/noise-chachapoly`: what five ChaCha20-Poly1305 faults do to
  Noise_XX and Noise_XK, which Wycheproof vectors catch each, five new
  vectors for one of the two they miss, and a judge for vectors of your own.
- `docs/capture-the-shrimp.md`: a draft of a bounty program around that.
- A tank with a swimming shrimp on the help screen and at startup, a shimmer
  on the title of the pane that gets the focus, and a glint on status
  messages. `SHRIMP_MOTION=off` turns it off.

### Changed

- App frames in an export are numbered by their position in the recording, as
  the other layers are. `export` refuses a recording whose manifest names
  another recording than its directory.

### Fixed

- Esc and then a key, typed fast, no longer types the key into the filter: the
  filter clears and the key acts. Alt+backspace deletes a word.
- `y` and `Y` say so when there is nothing selected to copy.

## [0.1.0] - 2026-12-14

First release.

- Browse the Wycheproof vectors: files, tests and detail panes; filters by
  text, result and flag; flag notes with bug type, effect and CVEs; hex inputs
  with byte counts and printable decodings; copy a test as JSON.
- `record`: capture sessions as app screens, VHS frames and eBPF traces of
  every write to the terminal, on this machine, colima, a docker context, an
  ssh host, or a boxxy guest.
- vm:// addresses for machines, recordings, layers and frames.
- `export`: vectors and recordings into an AES-256-GCM encrypted DuckDB file.
- `query`: SQL over an export, with rvbbit's semantic operators on OpenRouter
  or on any OpenAI-compatible server, local models included.
- `llm`: ollama and opencode on a VM.
