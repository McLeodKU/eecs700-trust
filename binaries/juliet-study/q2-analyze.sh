#!/usr/bin/env bash
# q2-analyze.sh - run q2_exec_analysis.py inside the localhost/juliet-study
# container (which has cargo + python3), with the repo mounted read-write so the
# Rust projects can build (target/) and the CSVs can be written back to the host.
#
# All arguments are passed straight through to q2_exec_analysis.py, e.g.:
#   binaries/juliet-study/q2-analyze.sh
#   binaries/juliet-study/q2-analyze.sh --filter CWE415 --reps 50
#   binaries/juliet-study/q2-analyze.sh --model claude-opus-4-8 --exp case1
#
# Must run inside WSL (where podman lives). Output lands in
# binaries/juliet-study/reports/q2/{exec_summary.csv,exec_detail.csv}.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE="${IMAGE:-localhost/juliet-study}"
WORKDIR="/work/binaries/juliet-study"

podman image exists "$IMAGE" || {
    echo "image $IMAGE not found; build it with binaries/juliet-study/setup.sh" >&2
    exit 1
}

exec podman run --rm \
    -v "$REPO":/work:rw \
    -w "$WORKDIR" \
    "$IMAGE" \
    python3 -I q2_exec_analysis.py "$@"
