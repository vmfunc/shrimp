#!/usr/bin/env bash
# Runs one recording inside the capture image. /rec/session.tape is the tape;
# every layer is written under /rec. EBPF=1 adds the kernel layer and needs
# a privileged container.
set -euo pipefail
REC=/rec
bp=""
shrimp clock > "$REC/clock.json"
if [ "${EBPF:-0}" = 1 ]; then
  mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || true
  mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
  bpftrace /capture/writes.bt > "$REC/ebpf.txt" 2> "$REC/ebpf.err" &
  bp=$!
  for _ in $(seq 150); do
    grep -q '^READY' "$REC/ebpf.txt" 2>/dev/null && break
    if ! kill -0 "$bp" 2>/dev/null; then
      echo "bpftrace exited before attaching:" >&2; cat "$REC/ebpf.err" >&2; exit 3
    fi
    sleep 0.2
  done
  grep -q '^READY' "$REC/ebpf.txt" || { echo "bpftrace did not attach in 30s" >&2; cat "$REC/ebpf.err" >&2; exit 3; }
fi
bpftrace --version > "$REC/bpftrace.version" 2>/dev/null || true
vhs --version > "$REC/vhs.version" 2>/dev/null || true
uname -srm > "$REC/kernel.version"
status=0
vhs "$REC/session.tape" > "$REC/vhs.log" 2>&1 || status=$?
if [ -n "$bp" ]; then
  sleep 0.5
  kill -INT "$bp" 2>/dev/null || true
  wait "$bp" 2>/dev/null || true
fi
if [ "$status" != 0 ]; then cat "$REC/vhs.log" >&2; fi
exit "$status"
