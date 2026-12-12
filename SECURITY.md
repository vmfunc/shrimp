# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/vmfunc/shrimp/security/advisories/new),
not in a public issue.

## What to know before you use some features

- **`record --ebpf`** runs the capture container with `--privileged`, so that
  bpftrace can attach to the kernel. That container has full access to the
  machine it runs on. Use a VM you can spare, not a shared host.
- **`boxxy serve`**, which shrimp uses to manage boxxy guests, evaluates any
  expression POSTed to it, listens on every interface, and allows any CORS
  origin. Run it only on a network you trust.
- **Export keys** are read from `--key-file`, `$SHRIMP_DB_KEY`, or the
  terminal, never from a command-line argument, so they do not show up in
  process lists or shell history. Anyone with the key can read the export.
- **Recordings** hold everything shrimp drew and wrote to the terminal during
  the session.
- **`query`** installs the rvbbit extension from DuckDB's community extension
  repository. Unless you pass `--llm`, `--mock` or `--no-rvbbit`, rvbbit sends
  the text your query feeds its operators to OpenRouter.
- **`llm up`** publishes the model server on `127.0.0.1` only.
