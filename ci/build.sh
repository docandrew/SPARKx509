#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export ALR_NON_INTERACTIVE=1
export NO_COLOR=1

echo "== default build =="
alr -n --no-tty build

echo "== smoke tests =="
tests/smoke/run.sh
tests/smoke/run_mldsa.sh

echo "== extended key usage tests =="
tests/eku/run.sh

echo "== name constraints tests =="
tests/nc/run.sh

echo "== revocation tests =="
tests/revocation/run.sh
