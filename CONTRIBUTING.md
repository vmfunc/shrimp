# Contributing

Issues and pull requests are welcome.

- Run `gofmt`, `go vet ./...`, `go vet -tags nostore ./...` and
  `go test ./...` before sending a change. CI runs the same.
- Changes to the interface should keep every screen within the terminal's
  bounds: the UI tests check this at several sizes. Run the real-checkout
  sweep as well:
  `WYCHEPROOF_DIR=~/src/wycheproof go test ./internal/ui -run RealScreens`.
- To record from a checkout, pass `--src .`: a development build has no
  published version to build the capture image from.
- The capture image (`internal/record/vm`) builds without DuckDB
  (`-tags nostore`). Keep cgo out of everything but `internal/store`.
- By contributing, you agree that your contribution is licensed under the
  Apache License 2.0.
