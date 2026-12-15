# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/vmfunc/shrimp/security/advisories/new),
not in a public issue.

## What to know before you use some features

- **`record --ebpf`** runs the capture container with `--privileged`, so that
  bpftrace can attach to the kernel. That container has full access to the
  machine it runs on. Use a VM you can spare, not a shared host.
- **A tape is code.** `record --tape` types the tape into a shell. Play only
  tapes you would run as a script; with `--ebpf` that shell is root in the
  privileged container.
- **The ebpf layer shows what the kernel carried, not who wrote it.** The
  trace keeps writes by any process named `shrimp` on the capture machine, and
  a tape can start another process of that name.
- **`boxxy serve`**, which shrimp uses to manage boxxy guests, evaluates any
  expression POSTed to it, listens on every interface, and allows any CORS
  origin. Run it only on a network you trust.
- **Export keys** are read from `--key-file`, `$SHRIMP_DB_KEY`, or the
  terminal, never from a command-line argument, so they do not show up in
  process lists or shell history. Any bytes can be a key. Anyone with the key
  can read the export, and a short key can be guessed.
- **Recordings** hold everything shrimp drew and wrote to the terminal during
  the session. A recording is files and directories only: shrimp removes links
  from what a capture returns, and refuses to export or prove a recording that
  has one.
- **A `proof://` address** pins the bytes of a recording. It does not show
  that the recording is honest, and a frame proof checked without an address
  you trust shows only that the proof file agrees with itself.
- **An export from someone else is a database they wrote**, views included,
  and a view runs when you query it. `query` never installs or loads an
  extension on demand, so a view cannot fetch URLs. With `--no-rvbbit` it also
  cannot read files outside the export. With rvbbit loaded it can read files
  you can read and pass them to rvbbit's operators, which send text to the
  model provider. Query exports you did not make with `--no-rvbbit`.
- **`query`** installs the rvbbit extension from DuckDB's community extension
  repository. Unless you pass `--llm`, `--mock` or `--no-rvbbit`, rvbbit sends
  the text your query feeds its operators to OpenRouter.
- **`query --llm`** runs a bridge on a loopback port for as long as the query
  runs. It has no password: any program on your machine can reach the model
  server through it in that time. It does not forward the gateway key.
- **Vector files, recordings and exports can hold escape sequences.** The
  browser passes only colour and style to the terminal, and `query` prints
  cell text with every control sequence removed. `query --json` is for
  programs and prints the data as it is.
- **`--update`** runs `git pull` in the vectors checkout it finds, which can
  be `./wycheproof` or `../wycheproof`.
- **`llm up`** publishes the model server on `127.0.0.1` only.
