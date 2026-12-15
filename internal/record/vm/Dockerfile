# Capture image: the TUI, VHS to drive and render it, bpftrace to watch its
# writes from the kernel. Build context: the shrimp source tree.
FROM golang:1.26@sha256:5f240956f965ebed294243ca174e775f8357e25d3a7bce8923d69c0909b08f7f AS build
WORKDIR /src
COPY . .
# nostore leaves out DuckDB (cgo): the capture side only needs the TUI.
RUN CGO_ENABLED=0 go build -tags nostore -o /out/shrimp .

FROM ghcr.io/charmbracelet/vhs:latest@sha256:7aeb3b71e4bb872e0177b6945a622c252ee9ced46b7a0007ede1b96c557799ca
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends bpftrace \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/shrimp /usr/local/bin/shrimp
COPY internal/record/vm/capture.sh internal/record/vm/writes.bt /capture/
ENTRYPOINT ["bash", "/capture/capture.sh"]
