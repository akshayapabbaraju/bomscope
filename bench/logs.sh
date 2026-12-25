#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
compose logs --tail=50 "${@:-parsing-worker}"
