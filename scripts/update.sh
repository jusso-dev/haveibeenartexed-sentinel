#!/usr/bin/env bash
# Daily update: rebuild every generated file from the upstream feeds. Safe to run any time; it writes
# nothing when the feeds have not changed. Used by the T3 Code schedule and by hand.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/build_watchlists.py "$@"
python3 scripts/build_stix.py
python3 scripts/build_attribution.py
python3 -m unittest -q tests/test_build.py
