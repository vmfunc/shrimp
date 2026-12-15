# Changelog

## [Unreleased]

- `proof://` addresses: `shrimp prove` gives a recording the root of a Merkle
  tree over all its frames, and a standalone proof for one frame; `shrimp
  verify` checks both. `record` prints the address.
- An animated shrimp on the help and indexing screens, in colours that travel
  along its body. It animates only while one of those screens is open.
- Esc and then a key, typed fast, no longer types the key into the filter: the
  filter clears and the key acts.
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
