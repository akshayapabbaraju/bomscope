#!/usr/bin/env bash
# Run the ingestion watcher once over bench/sboms (stage the SBOMs first).
source "$(dirname "$0")/lib.sh"
test -n "$(ls -A "$SBOM_SOURCE_DIR" 2>/dev/null)" || { echo "nothing staged in $SBOM_SOURCE_DIR" >&2; exit 1; }
compose up -d --no-deps --force-recreate ingestion-watcher
echo "watcher started; follow it with: bench/logs.sh ingestion-watcher"
