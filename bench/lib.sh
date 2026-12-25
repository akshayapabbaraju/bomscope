# Shared settings for the bench scripts. Sourced, not run.
set -euo pipefail
BOMHORT_REPO=https://github.com/seebom-labs/BOMHort.git
# Pinned upstream commit (2026-12-21). Finding counts depend on it: see README.
BOMHORT_SHA=ecc08e3843a24117a8f937688ff1672e4f642b5f
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$ROOT/.cache/bomhort"
# A separate Compose project: never reuses or wipes a developer's own BOMHort volumes.
export COMPOSE_PROJECT_NAME=bomscope
export SBOM_SOURCE_DIR="$ROOT/bench/sboms"
compose() { (cd "$SRC" && docker compose --env-file "$ROOT/bench/bomhort.env" "$@"); }
