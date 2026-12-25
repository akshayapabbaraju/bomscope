#!/usr/bin/env bash
# Start a pinned BOMHort (no UI) for the bench. The watcher starts in ingest.sh.
source "$(dirname "$0")/lib.sh"
if [ ! -d "$SRC/.git" ]; then
  git clone --quiet "$BOMHORT_REPO" "$SRC"
fi
if ! git -C "$SRC" cat-file -e "$BOMHORT_SHA^{commit}" 2>/dev/null; then
  git -C "$SRC" fetch --quiet origin
fi
git -C "$SRC" checkout --quiet --detach "$BOMHORT_SHA"
mkdir -p "$SBOM_SOURCE_DIR"
compose up -d --build clickhouse originals-init api-gateway parsing-worker
echo "waiting for the API..."
for _ in $(seq 1 60); do
  if curl -fsS http://localhost:8080/readyz >/dev/null 2>&1; then
    echo "BOMHort $(git -C "$SRC" rev-parse --short HEAD) is ready on http://localhost:8080"
    exit 0
  fi
  sleep 3
done
echo "API did not become ready; see: (cd .cache/bomhort && COMPOSE_PROJECT_NAME=bomscope docker compose logs api-gateway)" >&2
exit 1
