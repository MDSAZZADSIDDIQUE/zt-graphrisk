#!/usr/bin/env bash
# ZT-GraphRisk Linux / WSL2 entrypoint wrapper.
# Thin wrapper around `python -m zt_graphrisk.run` (the canonical entrypoint).
#
# Usage:
#   ./scripts/run.sh                                # scale_small, full pipeline
#   ./scripts/run.sh configs/scale_large.yaml       # different config
#   ./scripts/run.sh configs/scale_small.yaml data  # single stage
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

CONFIG="${1:-configs/scale_small.yaml}"
STAGE="${2:-all}"

# Harmless on Linux; matches the Windows wrapper for parity.
export KMP_DUPLICATE_LIB_OK="${KMP_DUPLICATE_LIB_OK:-TRUE}"

echo "[run.sh] python -m zt_graphrisk.run --config ${CONFIG} --stage ${STAGE}"
exec python -m zt_graphrisk.run --config "${CONFIG}" --stage "${STAGE}"
