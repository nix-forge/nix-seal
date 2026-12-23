#!/usr/bin/env bash
# Run one fuzz target for a number of seconds on the stable toolchain.
set -euo pipefail
cd "$(dirname "$0")/.."
exec cargo fuzz run "$1" --sanitizer none -- -max_total_time="$2"
