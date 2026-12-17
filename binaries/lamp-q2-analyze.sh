#!/usr/bin/env bash
# lamp-q2-analyze.sh - run lamp_q2_exec.py inside the localhost/juliet-study
# container (which has cargo + python3; the LAMP Rust ports are std-only, so the
# Juliet image's toolchain builds them fine), with the repo mounted read-write so
# the Rust projects can build (target/) and the CSV can be written back to the host.
#
# All arguments pass straight through to lamp_q2_exec.py, e.g.:
#   binaries/lamp-q2-analyze.sh
#   binaries/lamp-q2-analyze.sh --study apache2-study --exp case1
#   binaries/lamp-q2-analyze.sh --filter ap_escape_quotes --reps 30
#
# Must run inside WSL (where podman lives). Output lands in
# binaries/lamp_reports/q2/exec_summary.csv.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${IMAGE:-localhost/juliet-study}"
WORKDIR="/work/binaries"

podman image exists "$IMAGE" || {
    echo "image $IMAGE not found; build it with binaries/juliet-study/setup.sh" >&2
    exit 1
}

exec podman run --rm \
    -v "$REPO":/work:rw \
    -w "$WORKDIR" \
    "$IMAGE" \
    python3 -I lamp_q2_exec.py "$@"
