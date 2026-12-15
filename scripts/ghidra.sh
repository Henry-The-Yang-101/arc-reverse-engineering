#!/bin/bash
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
export JAVA_HOME="$(/usr/libexec/java_home -v 21)"
export GHIDRA_HEADLESS_MAXMEM="${ARC_GHIDRA_MAXMEM:-6G}"
exec "$ROOT_DIR/tools/ghidra_12.1.4_PUBLIC/support/analyzeHeadless" "$@"
