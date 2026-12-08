#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_dir"

if [[ ! -x .venv/bin/python ]]; then
  printf '%s\n' 'Python environment .venv/bin/python not found.' >&2
  exit 1
fi

output_dir="${1:-artifacts/experiment-40x10-$(date +%Y%m%d-%H%M%S)}"
printf 'Results will be written to %s\n' "$output_dir"
exec .venv/bin/python -m drift_detection.cli lab-batch --apply-scenario \
  --repetitions-per-topology 5 --timeout 180 --output "$output_dir"
