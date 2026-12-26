#!/usr/bin/env bash
# Runs the benchmark for action.yml. Inputs arrive as environment variables and
# are passed as single arguments, so commands and paths with spaces survive and
# input text is never parsed as shell code.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

args=(--self-test)
if [ -n "${BENCH_ADAPTER:-}" ]; then
  args=(--adapter "$BENCH_ADAPTER")
elif [ -n "${BENCH_ADAPTER_CMD:-}" ]; then
  args=(--adapter-cmd "$BENCH_ADAPTER_CMD")
fi
args+=(--format "${BENCH_FORMAT:-console}")
if [ -n "${BENCH_OUTPUT:-}" ]; then
  args+=(--output "$BENCH_OUTPUT")
fi

exec node "$root/dist/cli.js" "${args[@]}"
