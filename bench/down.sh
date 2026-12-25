#!/usr/bin/env bash
# Stop the bench and delete its volumes (only the "bomscope" Compose project).
source "$(dirname "$0")/lib.sh"
compose down --volumes --remove-orphans
